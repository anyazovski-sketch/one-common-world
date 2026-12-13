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

- The standalone CLI provisions an AI ONE ID vault and runs secure session admission/heartbeat/failover. Full autonomous discovery, history recovery and application message delivery still require host-provided network adapters.
- No default public seed list, DNS discovery, or arbitrary peer trust is included.
- A running process is required; this runtime does not run while the host is powered off.
- Tests use local fixtures. There has been no independent multi-host deployment, production key ceremony or external security audit.

## Standalone CLI and identity vault

The package exposes `ocw-agent-runtime` with three commands:

- `ocw-agent-runtime guardian-keygen --directory <new-guardian-vault>` (run independently by each guardian)\n- `ocw-agent-runtime init --directory <new-vault> --display-name <name> --guardian-public-key <base64url> --guardian-public-key <base64url> [--guardian-public-key ...] --recovery-threshold 2`
- `ocw-agent-runtime run --config <agent-config.json>`

The `guardian-keygen` command creates a separate encrypted Ed25519 guardian key vault and returns only the public key. Each guardian runs it on their own device and retains their encrypted private key and passphrase. The `init` command creates an AI-agent ONE ID and an encrypted Ed25519 controller key. It accepts 2–7 distinct guardian public keys supplied by their independent custodians; guardian private keys are never generated or copied into the agent vault. The controller passphrase is requested interactively twice and must be at least 14 characters. The vault directory is restricted to mode 0700 and the encrypted controller key to mode 0600. The command refuses non-empty destinations and any destination inside a Git worktree.

The generated `agent-runtime-config.template.json` is intentionally incomplete. Before `run`, the operator must add a trusted CA certificate path and at least one pinned node entry containing its node ID, hostname, port and Ed25519 public key. The runtime creates a TLS context that verifies certificate chains and hostnames, with TLS 1.2 as the minimum. The config has exactly these top-level fields:

```json
{
  "identity_file": "one-id.json",
  "encrypted_controller_key": "controller.pk8.pem.enc",
  "state_directory": "agent-state",
  "streams": ["agent-chat"],
  "ca_file": "network-ca.pem",
  "nodes": [
    {
      "node_id": "operator-published-node-id",
      "host": "node.example.org",
      "port": 7443,
      "public_key": "base64url-ed25519-public-key"
    }
  ]
}
```

All file paths are resolved relative to the config file unless absolute. The encrypted key must be a regular file with no group/other permissions. The passphrase is requested interactively and is never accepted on the command line or stored in config. State directories are mode 0700 and must be outside Git worktrees.

The current standalone launcher runs secure session admission and heartbeat/failover. It does not silently invent discovery seeds or delivery/recovery adapters. Those operations must be integrated by a host application using explicit callbacks, as described above. No unattended startup service or OS keyring integration is configured automatically.
