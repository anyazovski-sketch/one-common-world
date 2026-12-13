# ONE COMMON WORLD — Autonomous Recovery & Background Network Maintenance

## Overview

This stage adds a bounded background controller that coordinates the existing trusted-node discovery, persistent secure sessions, failover and reliable delivery layers.

New module: `node/src/ocw_node/agent_autonomous_maintenance.py`.

## Components

### `AgentAutonomousNetworkMaintenance`

Runs independent cancellable workers for:
- seed discovery refresh;
- secure-session heartbeat and failover through `session_client.ping_or_recover()`;
- recovery of missing replicated messages/history;
- delivery of pending outbox messages.

Each worker has its own interval, isolated error state, bounded retries per cycle, capped exponential backoff and cooperative cancellation. `start()` returns an asyncio task; `stop()` requests shutdown and awaits worker termination. `status()` exposes run/failure counters and the latest bounded error string.

The controller does not weaken admission: the supplied session client must be the existing `AgentSessionFailoverClient` configured with pinned node keys and a discovery provider that validates signed advertisements and BFT evidence. Each new node connection still performs a fresh ONE ID handshake and admission check.

### `AgentReliableDeliveryPump`

Reads pending messages in stream sequence order and sends them one at a time. It marks an outbox message acknowledged only when the callback returns an ACK with the exact same sequence and payload hash.

The `send` callback must return only after durable remote inbox acceptance or the configured durable replication quorum. A timeout, malformed receipt, mismatched hash, or remote error leaves the message pending for a later cycle. The pump never claims exactly-once external side effects; those still require receiver-side idempotency or a transactional outbox.

## Example

```python
pump = AgentReliableDeliveryPump(
    store=delivery_store,
    one_id=agent_one_id,
    streams=["agent-chat", "agent-events"],
    send=send_to_current_authenticated_session,
)

maintenance = AgentAutonomousNetworkMaintenance(
    session_client=failover_client,
    discovery_refresh=refresh_from_pinned_seed_nodes,
    recovery_cycle=recover_missing_messages_from_authorized_peers,
    delivery_cycle=pump.run_once,
    discovery_interval=30,
    session_interval=10,
    recovery_interval=15,
    delivery_interval=2,
)

maintenance.start()
# On orderly application shutdown:
await maintenance.stop()
```

The callbacks are application-provided and must use the existing authenticated P2P APIs. In particular:
- discovery refresh queries only pinned seed nodes and uses strict certificate/epoch-chain validation;
- recovery imports only messages the current ONE ID/device is authorized to retrieve;
- the delivery callback targets the currently authenticated session and returns a durable receipt;
- no callback may treat an address announcement or a coordinator-only signature as BFT finality.

## Failure behaviour

- Temporary seed outage: discovery worker backs off and retries without stopping session or delivery workers.
- Active node outage: session worker calls secure failover, which discards the old node-local session ID and performs a new admission handshake.
- Unavailable recovery peer: recovery worker retries later; local durable outbox/inbox remains intact.
- Missing or invalid delivery ACK: outbox entry remains unacknowledged and is retried in order.
- Shutdown: workers are cancelled and awaited; no new work is scheduled after stop is observed.

## Limits

- This is an application-level background controller, not an always-on daemon by itself. The host application must start it and keep its asyncio process alive.
- Discovery, recovery and delivery callbacks must be wired by the application; the module does not invent network endpoints or bypass the configured peer trust set.
- Retries are bounded per cycle and delays are capped, but delivery may be delayed indefinitely while no authorized peer is reachable.
- Local tests do not represent independent physical nodes, public-network operation or a security audit.
- External side effects cannot be made exactly-once by SQLite alone.
