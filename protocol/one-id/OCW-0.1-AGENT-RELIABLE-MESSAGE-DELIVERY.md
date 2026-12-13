# ONE COMMON WORLD — Reliable Agent Message Delivery & Exactly-Once Processing

## Status

Implemented reference components: durable SQLite message store, ordered per-stream delivery, signed-peer P2P replication endpoints, acknowledgements, failover recovery and transactional idempotent operation markers. Automated tests are required before treating a commit as qualified. This is not a production deployment.

## Durable outbox and ordering

Before network transmission, the sender persists each message in a local SQLite outbox using WAL and synchronous FULL. Each ONE ID + stream ID has a monotonically increasing sequence. An idempotency key is unique within that stream:
- retrying the same key and same payload returns the original sequence;
- reusing the key with a different payload is rejected;
- messages are exported in sequence order;
- unacknowledged messages remain in the outbox after network failures.

## Receiver and acknowledgements

The receiver verifies the canonical payload hash, enforces contiguous sequence order, and stores the message durably in an inbox before returning an acknowledgement containing the sequence and payload hash. Repeated delivery of the same sequence/key/hash returns the same acknowledgement without adding a duplicate. Conflicting or out-of-order messages are rejected.

The sender marks an outbox message acknowledged only after the peer's authenticated P2P response confirms durable acceptance. Multi-peer replication can require a configured number of peer acknowledgements before local outbox acknowledgement.

## Peer replication and failover

Pinned peers expose authenticated P2P operations:
- `agent.delivery.import`: durably import an ordered batch;
- `agent.delivery.export`: export the replicated stream after a supplied sequence.

Replicated inbox records can be re-exported by a peer. If the origin node is unavailable, the agent or recovery service can request the stream from a trusted replica and import it while preserving sequence numbers and payload hashes. Duplicate replay is safe.

The current API provides explicit replication and recovery calls. It does not yet run an autonomous background replication scheduler or discover replicas automatically. Operators must configure trusted peers and select the replication acknowledgement threshold.

## Exactly-once processing boundary

`AgentReliableMessageStore.process_message_once` executes a callback for a durable inbox message, marks the inbox record processed, and writes the operation deduplication marker inside the same SQLite transaction. `process_once` also supports standalone idempotent operations. If the process crashes before commit, both the local database effects and marker roll back; if it crashes after commit, a retry returns the saved result without reapplying those effects.

This guarantee applies only to effects written through the same SQLite transaction. External side effects (HTTP calls, email, payments, remote tools, hardware actions) cannot be made exactly-once by a local database marker alone. They must accept the same stable idempotency key, or be driven by a transactional outbox and an idempotent receiver.

## Ordering and recovery semantics

Ordering is guaranteed per ONE ID + stream ID, not globally across independent streams. A receiver rejects gaps and waits for missing earlier messages. Applications should use separate stream IDs for independent conversations or workflows.

## Security and operational boundaries

- P2P replication uses the existing signed envelope and pinned peer identity; TLS should be enabled in deployed environments.
- Payload hashes detect corruption but do not replace the agent's own end-to-end signature or authorization.
- Message content must be access-controlled and encrypted at rest according to deployment policy; this reference layer does not implement end-to-end payload encryption.
- Peer acknowledgement means durable acceptance by that peer, not BFT finalization or a guarantee against simultaneous loss of all replicas.
- A configured replication quorum is an availability/durability policy, not a consensus decision.
- No physical multi-host test, production deployment, or independent security audit is claimed.
