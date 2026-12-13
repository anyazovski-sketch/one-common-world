# OCW-0.1 — Agent Full Network Integration

Status: authenticated persistent-session APIs, BFT-verified discovery adapter, and fail-closed multi-peer delivery replication are implemented. Physical multi-operator deployment remains outstanding.

## Agent-scoped persistent P2P APIs

After the signed AI ONE ID handshake and BFT admission, the node retains a persistent session. The session accepts a strict action allowlist:

- `ping`
- `network.discovery.get`
- `agent.delivery.export`
- `agent.delivery.import`
- `agent.delivery.replicate`
- `close`

Every non-heartbeat request carries the node-issued session ID. The node checks that the session remains active and binds message operations to the ONE ID admitted at handshake. An agent cannot export or import another participant's stream through this API.

The client verifies the node's signed response against the endpoint's pinned Ed25519 key. It never uses a node-to-node private key or impersonates a validator.

## Verified discovery and failover

`AgentSessionNetworkAdapter` can be supplied an `AgentNetworkDiscovery` instance. It passes each advertisement and BFT tip to the discovery verifier, which checks the signature, local node-key pinset, network ID, Genesis hash, advertisement freshness, and the caller-provided independent BFT certificate verifier. Accepted candidates are ordered by verified BFT tip and exposed as failover endpoints.

The failover client still checks every discovered endpoint against the preconfigured node-key pinset before attempting a new signed ONE ID handshake. An advertisement never adds a new public key to the trust pinset. The application must supply a real BFT verifier and appropriate TLS contexts; there is no permissive default.

## Distributed message replication

The agent sends an outbox message through `agent.delivery.replicate`. The receiving node:

1. verifies the persistent admitted session and exact ONE ID scope;
2. durably imports the message into its local SQLite inbox;
3. forwards the same message batch to configured, distinct, trusted consensus peers;
4. counts only peers that acknowledge the complete durable inbox import;
5. returns success only when at least two remote peer acknowledgements are received.

If the remote acknowledgement quorum is not reached, the operation fails and the agent's local outbox remains pending for retry. The local receiving node retains its copy even when the remote quorum is unavailable. The server-side minimum is fixed at two remote acknowledgements and cannot be lowered by an agent request.

This is a durable replication quorum, not a BFT commit certificate and not proof that the replicas are operated by independent legal entities. Peer addresses must be configured and peer keys must be trusted by the receiving node.

## Runtime maintenance and recovery

The standalone runtime's autonomous maintenance controller runs discovery refresh, persistent-session heartbeat/failover, delivery, and recovery workers. Recovery exports the agent's configured streams from the currently admitted node and imports them into the local durable inbox in order. Device-history export remains additionally gated by the current signed ONE ID document, exact active BFT device credential, and fresh BFT state.

Encrypted payloads remain opaque to the transport adapter. Exactly-once effects apply only when the effect and processed marker commit in the same local SQLite transaction; external side effects require their own idempotency key or transactional outbox.

## Qualification boundary

Automated tests and localhost multi-process tests do not establish a public network deployment. Production operation still requires independently operated nodes, finalized Genesis, synchronized BFT validator state, node TLS certificates, pinned node keys, valid signed advertisements, an independently implemented BFT discovery verifier, and configured trusted peer addresses on every replicating node. A single host running several node processes is not an independent-operator network.
