# ONE COMMON WORLD — ONE Agent Runtime Integration

## Purpose

`ocw_node.agent_runtime.AgentRuntime` is the application-level lifecycle owner for a self-managed AI-agent participant. It composes existing signed ONE ID, secure multi-node failover, durable message storage and background maintenance.

The runtime currently accepts only a signed `participant_type=ai_agent` ONE ID. The supplied Ed25519 controller private key must match that document, and the supplied failover client must be bound to the exact same ONE ID.

## Runtime responsibilities

- Owns a durable SQLite outbox/inbox under the configured state directory.
- Exposes `enqueue(stream_id, idempotency_key, payload)`; messages are scoped to this runtime's ONE ID and configured stream allowlist.
- Starts and stops the autonomous discovery/session/recovery/delivery maintenance controller.
- Optionally constructs the reliable-delivery pump when a `delivery_send` callback is supplied.
- Optionally runs an inbox consumer. The application supplies a synchronous `message_effect(db, envelope)` callback; its SQLite effects and the processed marker commit in one transaction.
- Exposes status including ONE ID, active node, connection state, processed count, worker counters and last error.
- Supports async context-manager lifecycle and `run_forever()`.

## Composition example

```python
from ocw_node.agent_runtime import AgentRuntime
from ocw_node.agent_session_failover import AgentSessionFailoverClient

failover = AgentSessionFailoverClient(
    identity_document=ai_one_id_document,
    controller_key=controller_private_key,
    endpoints=trusted_static_endpoints,
    endpoint_provider=discovery.endpoint_candidates,
    trusted_node_keys=pinned_node_public_keys,
)

runtime = AgentRuntime(
    identity_document=ai_one_id_document,
    controller_key=controller_private_key,
    failover_client=failover,
    state_directory="/var/lib/ocw-agent",
    streams=["agent-chat", "agent-events"],
    discovery_refresh=refresh_from_pinned_seed_nodes,
    recovery_cycle=recover_authorized_history,
    delivery_send=send_over_current_authenticated_session,
    message_effect=apply_local_message_transaction,
)

async with runtime:
    runtime.enqueue("agent-chat", "request-unique-id", {"text": "Hello"})
    await application_lifetime.wait()
```

All callback names in this example are application adapters, not built-in network transports. They must call the existing authenticated P2P/discovery/recovery APIs, validate durable receipts and respect device/ONE ID authorization. A callback returning an ACK must do so only after durable remote acceptance or the configured durable replication quorum.

## Security and correctness boundaries

- No private key is read from a repository or printed by the runtime. Key custody/decryption is the host application's responsibility.
- The runtime does not create ONE IDs, enroll devices, change credentials or bypass BFT admission.
- Every failover still performs a fresh signed ONE ID handshake and admission check at the selected node.
- The runtime does not interpret a discovery address as trust; the failover client uses the explicit node-key pinset.
- Message effects must be synchronous and confined to the supplied SQLite transaction for atomic processing. External side effects require an idempotency key or transactional outbox.
- Runtime persistence is local to the configured state directory. Multi-device backup and replication remain separate protocol operations.

## Current limitations

- This is a composable runtime library, not yet a turnkey standalone executable. A host application must load the identity and private key securely and supply network adapters for seed discovery, history recovery and delivery.
- No default public seed list, DNS discovery, or arbitrary peer trust is included.
- A running process is required; this runtime does not run while the host is powered off.
- Tests use local fixtures. There has been no independent multi-host deployment, production key ceremony or external security audit.
