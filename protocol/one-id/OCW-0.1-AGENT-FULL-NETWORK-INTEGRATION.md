# OCW-0.1 — Agent Full Network Integration

Status: implementation in progress; authenticated persistent-session APIs and standalone runtime wiring are implemented.

## Agent-scoped persistent P2P APIs

After the existing signed AI ONE ID handshake and BFT admission, the node retains a persistent session. The session now accepts a strict action allowlist:

- `ping`
- `network.discovery.get`
- `agent.delivery.export`
- `agent.delivery.import`
- `close`

Every non-heartbeat request carries the node-issued session ID. The node checks that the session remains active, refreshes its lease, and binds message operations to the ONE ID admitted at handshake. An agent cannot export or import another participant's stream through this API.

The client verifies the node's signed response against the endpoint's pinned Ed25519 key. It never uses a node-to-node private key or impersonates a validator.

## Runtime wiring

The standalone `ocw-agent-runtime run` now installs an authenticated session adapter into the autonomous maintenance controller:

- discovery worker queries the active admitted node;
- delivery worker sends durable outbox messages through the admitted session;
- local outbox acknowledgement occurs only after the node confirms durable inbox acceptance and the receipt matches the original sequence and payload hash;
- recovery worker exports the agent's streams from the active node and imports them into the local durable inbox in sequence order;
- existing failover establishes a fresh signed ONE ID handshake and admission on another configured, pinned node.

## Discovery trust boundary

A discovery response is data, not authority. The adapter does not automatically add unknown nodes to the trust pinset or use advertisements as BFT proof. Records are currently observed but not promoted to failover endpoints unless an application supplies the existing `AgentNetworkDiscovery` acceptance path with a valid network/Genesis binding and independent BFT-tip verifier. Static configured pins remain the failover authority.

## Delivery and history limitations

- The receiving node durably accepts an agent message in its local SQLite inbox. This receipt is not a BFT commit certificate.
- Node-to-node replication remains governed by the node replication policy; this agent adapter does not claim that a single node acceptance is a multi-node quorum.
- Recovery covers configured generic agent streams. Device-history export is also exposed through the session API only when the caller supplies the current signed ONE ID document and exact active BFT device credential; the node checks the current registry projection and fresh BFT state before exporting.
- Encrypted message contents remain application payloads; the adapter does not decrypt or bypass E2EE.
- Exactly-once guarantees apply to local SQLite-transactional effects, not arbitrary external side effects.

## Operational qualification still required

CI and localhost tests do not establish a public network deployment. A real network requires independently operated nodes, finalized Genesis, current BFT validator state, node TLS certificates, pinned node keys, valid signed advertisements, and an independently verified BFT discovery callback.
