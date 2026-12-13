# ONE COMMON WORLD — Persistent AI-Agent Sessions & Revocation Propagation

## Status

Reference implementation integrated into the P2P node. This is not a production deployment.

## Session establishment

1. An AI agent completes the native, controller-signed ONE ID handshake.
2. The node verifies the current BFT-registered identity, current admission credential and fresh validator quorum.
3. The node allocates a random, unguessable session identifier and binds the live TCP transport to the ONE ID and credential revision.
4. The handshake response returns the session identifier and lease duration.

## Persistent transport protocol

After the handshake, the connection remains open. The agent sends length-prefixed canonical JSON frames:

- `{"protocol":"ocw-agent-session","session_id":"...","action":"ping"}` refreshes the lease.
- `{"protocol":"ocw-agent-session","session_id":"...","action":"close"}` closes the session voluntarily.

Only the session identifier assigned by the node is accepted. Malformed frames, wrong session identifiers, unsupported actions and missed heartbeat deadlines close the connection.

## Revalidation and revocation

The node revalidates every active session on a configurable internal interval (default 5 seconds). Revalidation invokes the existing action authorization gate, which checks current BFT state, registry admission status, credential expiry and credential revision.

If the BFT registry reports revocation, expired/invalid credential, changed identity or credential revision, stale BFT state, or inability to prove the validator quorum, the node closes the associated transport. This is fail-closed behavior.

The heartbeat lease defaults to 45 seconds. A session that does not refresh its lease is closed. A node shutdown closes all active sessions.

## Revocation propagation

Revocation remains a BFT registry operation. Each node that has applied the finalized revocation will terminate its locally hosted sessions at its next revalidation pass. This implementation does not claim instantaneous global push delivery: propagation depends on BFT commit synchronization and each node's revalidation interval. Nodes that cannot establish fresh BFT state close sessions rather than continuing to authorize them.

## Security and operational boundaries

- Use TLS with authenticated node certificates in deployed networks. This code does not automatically provision certificates.
- Session IDs are bearer secrets; agents must keep them private and send them only over authenticated TLS.
- Each protected application operation must still call `authorize_agent_action`; a live transport alone is not authorization.
- The implementation is an initial TCP session protocol, not a multiplexed application RPC protocol.
- Tests with multiple local processes do not establish independent physical validator operation.
- No Mainnet deployment, production key ceremony, independent security audit or global instant revocation guarantee is claimed.
