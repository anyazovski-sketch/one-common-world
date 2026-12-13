# ONE COMMON WORLD — Autonomous Network Presence & Distributed Discovery

## Scope and trust model

This stage adds signed node advertisements, seed-based discovery, BFT-tip freshness ranking, and an optional discovery provider for the existing persistent-session failover client.

Discovery is deliberately not permissionless trust. A node is eligible only when its Ed25519 public key is already pinned locally, its advertisement signature and lifetime are valid, it advertises the expected network ID and Genesis hash, and a caller-supplied verifier independently validates its BFT commit certificate/current tip. Finding an address never adds a key to the trust pinset.

## Signed advertisements

`create_node_advertisement` signs:
- node ID and Ed25519 public key;
- advertised host and port;
- network ID and Genesis hash;
- issuance and expiry timestamps (15–600 second TTL).

`verify_node_advertisement` checks the exact schema, key-to-node-ID binding, pinset membership, network/Genesis binding, lifetime and signature.

## Seed discovery

P2P message `network.discovery.get` returns a bounded list of configured `discovery_records` (maximum 256). Each record contains:
- `advertisement`: signed node advertisement;
- `bft_tip`: commit certificate or another object accepted by the application's strict BFT verifier.

Configure seed records out of band when starting a P2P node. Seed responses themselves are authenticated by the existing signed P2P envelope and peer pinset. The receiving `AgentNetworkDiscovery` independently validates every advertised node and its BFT evidence. Invalid, unknown, expired, wrong-network, or stale records are ignored.

`AgentNetworkDiscovery.async_discover_from_seeds` queries trusted seed nodes concurrently, stores accepted records durably, and ranks candidates by verified BFT epoch/height. The supplied `verify_bft_tip(node_id, evidence)` callback must validate the commit certificate against the expected validator set and historical epoch chain, including network/Genesis continuity; a boolean based only on the advertised height is not sufficient.

## Autonomous failover integration

`AgentSessionFailoverClient` accepts:
- `endpoint_provider`: an async callable returning discovered `AgentNodeEndpoint` candidates;
- `trusted_node_keys`: explicit node-ID to Ed25519 public-key pinset.

Discovered endpoints are checked against this pinset before use. The client attempts fresh session handshakes and the existing node-side ONE ID/BFT admission checks. It never transfers a node-local session ID to another node. If discovery is unavailable, configured static trusted endpoints remain available as fallback.

Example integration:

```python
discovery = AgentNetworkDiscovery(
    database="agent-discovery.sqlite3",
    trusted_node_keys=pinned_node_keys,
    network_id=network_id,
    genesis_hash=genesis_hash,
    verify_bft_tip=verify_commit_certificate_callback,
)
await discovery.async_discover_from_seeds(seed_endpoints, p2p_request)
client = AgentSessionFailoverClient(
    identity_document, controller_key, static_endpoints,
    endpoint_provider=discovery.endpoint_candidates,
    trusted_node_keys=pinned_node_keys,
)
await client.maintain()
```

The example's `verify_commit_certificate_callback` must perform actual certificate and epoch-chain verification; it is application-supplied, not inferred from a self-reported tip.

## Operational limitations

- Seed records are operator-configured and periodically refreshed; this is not a DHT or permissionless global directory.
- The P2P node serves its configured discovery record list; it does not yet autonomously scrape/gossip arbitrary endpoints or refresh its own signed advertisement.
- BFT freshness depends on the strict caller-supplied certificate verifier. Discovery alone does not finalize consensus.
- A new endpoint remains unusable unless its key is pinned out of band.
- Local tests do not represent independent physical validators or a deployed public network.
- TLS must be configured for production endpoints. This reference implementation has not received an independent security audit.
