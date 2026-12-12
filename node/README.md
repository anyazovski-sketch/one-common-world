# Node

Reference node implementation area. The initial stage will define the HTTP API, peer discovery, event validation, replication, storage, and node capability reporting.

## Automated tests

GitHub Actions runs the Python test suite for changes under `node/`, `protocol/schemas/`, and `tests/vectors/`.

## ONE ID Core

The identity module is in `src/ocw_node/one_id.py`. It supports:

- `create_one_id(...)` — create a stable random ONE ID and its initial signed document.
- `verify_one_id(document)` — validate a document's self-signature and basic structure.
- `rotate_controller_key(...)` and `verify_one_id_transition(...)` — key rotation and adjacent revision verification.
- `create_recovery_approvals(...)` and `recover_one_id(...)` — threshold-based key recovery.
- `encrypt_private_key(...)` and `decrypt_private_key(...)` — password-encrypted PKCS#8 private-key serialization.

See `../protocol/one-id/OCW-0.1-ONE-ID-CORE.md`.

## Distributed ONE ID infrastructure

The first reference components are in `src/ocw_node/distributed_one_id.py`:

- `GuardianNode` validates a recovery request, checks its pinned guardian membership, and signs an approval.
- `sign_recovery_request(...)` creates proof of possession from the proposed replacement controller key.
- `SQLiteRegistry` atomically registers genesis documents, advances adjacent revisions, stores history, and durably consumes recovery request IDs to prevent replay.
- `validate_recovery_request(...)` enforces protocol version, request ID shape, signature, clock skew, and fixed one-hour validity.

Example storage is SQLite and is intentionally a single-node reference adapter. It is not a distributed consensus implementation. Production nodes require replicated state, quorum finality, fork quarantine/resolution, peer authentication, and independent security review.

See `../protocol/one-id/OCW-0.1-DISTRIBUTED-INFRASTRUCTURE.md` for the protocol and security requirements.

## ONE ID P2P Network Layer

The asynchronous transport is implemented in `src/ocw_node/p2p.py`:

- `P2PNode` serves and sends length-prefixed TCP messages.
- Ed25519-signed envelopes identify each node and authenticate every message.
- Peer keys must be explicitly pinned by the operator; discovery never silently establishes trust.
- Durable per-sender message IDs prevent transport replay after restart.
- Supported messages: ping, identity.publish, identity.get, recovery.request, and recovery.approval.
- Registry and Guardian operations are delegated to the existing ONE ID components.

The reference accepts separate server-side and client-side TLS contexts. Without TLS it is suitable only for local tests/development. P2P transport is not consensus: the SQLite Registry remains a single-node adapter. Production deployment still needs TLS provisioning, peer enrollment/discovery, replication anti-entropy, consensus/finality, fork resolution, rate limiting, and independent review.

See `../protocol/one-id/OCW-0.1-P2P-NETWORK-LAYER.md`.


## ONE ID Distributed Consensus foundation

The initial BFT consensus primitives are in `src/ocw_node/consensus.py`:

- Validator sets enforce the configured `N >= 3f + 1` bound and derive a `2f + 1` quorum.
- Ed25519 PREPARE/COMMIT votes are bound to epoch, height, round, phase, and value hash.
- Quorum certificates reject duplicate signers, mixed statements, stale epochs, and insufficient votes.
- `PersistentVoteStore` durably prevents a validator from signing conflicting values for the same round and phase.

This is a consensus foundation, not a complete BFT engine: safe view changes, cross-round locks, proposal networking, commit finality, checkpoint/recovery, and P2P integration remain future work. See `../protocol/one-id/OCW-0.1-DISTRIBUTED-CONSENSUS.md`.
