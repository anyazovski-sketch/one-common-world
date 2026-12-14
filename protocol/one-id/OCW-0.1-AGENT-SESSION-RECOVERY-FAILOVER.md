# ONE COMMON WORLD — Secure Agent Session Recovery & Multi-Node Failover

## Status

Reference client implementation and automated tests are committed. This is not a Mainnet deployment.

## Objective

Preserve the AI agent's ONE ID when a node or transport becomes unavailable. A failed transport is not an identity failure and does not transfer or recreate identity. The agent reconnects to another trusted node using its existing signed ONE ID and controller key.

## Trusted endpoint configuration

The client is configured with an explicit allowlist of node endpoints. Each endpoint contains:
- stable node ID;
- hostname and TCP port;
- pinned Ed25519 node public key;
- optional TLS client context.

The client does not discover arbitrary peers or trust a node merely because it is reachable. Deployments should use TLS with authenticated certificates and out-of-band verified node-key pins.

## Recovery protocol

1. Detect transport failure from a failed heartbeat or closed TCP stream.
2. Discard the failed node-local session ID. It is never reused on another node.
3. Try other configured trusted endpoints.
4. For each endpoint, establish a new transport and create a fresh controller-signed handshake with a new nonce and message ID.
5. The destination node independently checks the current signed ONE ID, BFT-finalized admission, current credential revision, and fresh validator quorum.
6. Verify the destination node's signed admission response and ensure it names the same ONE ID.
7. Only then retain the new node-local persistent session.

If the alternate node has not synchronized the latest BFT revocation, its freshness gate must reject or fail closed according to the existing BFT quorum check. If all endpoints are unavailable or deny admission, the client remains disconnected; it does not bypass verification.

## Client API

`AgentNodeEndpoint` describes a pinned endpoint.

`AgentSessionFailoverClient` provides:
- `connect()`: connect to a trusted node;
- `ping_or_recover()`: heartbeat, then recover after transport failure;
- `recover()`: discard the old session and try alternate nodes;
- `maintain()`: periodic heartbeat and recovery loop;
- `close()`: close the active session;
- `configure_message_recovery(store, streams)`: attach the agent's durable SQLite queue before connecting.

When a durable store and streams are configured, every successful fresh node admission automatically runs queue recovery before the new session is returned:
1. Export replicated messages from the newly admitted node in bounded sequence batches.
2. Validate every recovered record belongs to the same ONE ID and configured stream.
3. Import records into the local durable inbox with hash and duplicate checks.
4. Promote replicated inbox records into the active outbox while preserving sequence numbers and idempotency keys.
5. Forward pending ciphertext through the newly admitted session's `agent.delivery.replicate` operation.
6. Mark a local outbox item acknowledged only after the node confirms the exact sequence and payload hash with the configured durable replica quorum.

A candidate node is not accepted as active if this recovery path fails. The client closes that candidate and continues trying other trusted endpoints. `AgentRuntime` automatically binds its own durable store and configured streams to the failover client before starting maintenance.

## Identity and security guarantees

- ONE ID and controller key remain with the agent; failover does not rotate, replace, or transfer identity.
- Every destination requires a fresh native handshake and fresh BFT admission check.
- Session IDs are node-local bearer values and are never migrated.
- The response must be signed by the pinned destination node key.
- The admitted ONE ID must exactly match the configured agent ONE ID.
- No trusted node means no connection; failover is fail-closed.
- A credential revoked in finalized BFT state must not be re-admitted by a node that verifies fresh quorum state.

## Limitations

- Queue recovery requires a durable message store and explicit stream list. Without these optional settings, the client retains the original session-only behavior.
- No cross-node transfer of an open TCP socket is attempted; recovery creates a new connection.
- Endpoint discovery and key rotation governance remain separate network configuration concerns.
- A node's local freshness quorum is the authority for current admission; a stale or partitioned node must not be used as a fallback.
- Automated tests use controlled local fixtures; they do not prove operation across independent physical validators.
- No production TLS certificate issuance, Mainnet launch, or independent security audit is claimed.
