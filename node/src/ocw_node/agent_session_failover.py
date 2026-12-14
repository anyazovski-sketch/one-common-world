"""Secure multi-node failover for persistent AI-agent sessions.

A failover always performs a fresh ONE ID handshake and BFT admission check.
Session identifiers are node-local and are never transferred between nodes.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .crypto import raw_public_key_bytes
from .agent_reliable_delivery import AgentReliableMessageStore
from .agent_p2p_handshake import (
    AgentHandshakeError,
    AgentPersistentSession,
    connect_ai_agent_session,
)


@dataclass(frozen=True)
class AgentNodeEndpoint:
    node_id: str
    host: str
    port: int
    public_key: Any
    ssl_context: Any = None

    def __post_init__(self):
        if not isinstance(self.node_id, str) or not self.node_id:
            raise ValueError("node_id is required")
        if not isinstance(self.host, str) or not self.host:
            raise ValueError("host is required")
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 1 <= self.port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        if self.public_key is None:
            raise ValueError("pinned node public key is required")


class AgentSessionFailoverClient:
    """Reconnects the same ONE ID through trusted nodes, never restoring old sessions."""

    def __init__(self, identity_document: Mapping[str, Any], controller_key,
                 endpoints: Sequence[AgentNodeEndpoint], connector=None, timeout: float = 10,
                 endpoint_provider=None, trusted_node_keys: Mapping[str, Any] | None = None,
                 message_store: AgentReliableMessageStore | None = None,
                 message_streams: Sequence[str] = (),
                 message_min_replicas: int = 2,
                 message_batch_size: int = 100):
        if not isinstance(identity_document, Mapping) or not identity_document.get("one_id"):
            raise ValueError("signed ONE ID document is required")
        if not endpoints and endpoint_provider is None:
            raise ValueError("at least one trusted node endpoint or discovery provider is required")
        if endpoint_provider is not None and (not callable(endpoint_provider) or not trusted_node_keys):
            raise ValueError("discovery requires a callable provider and explicit node-key pinset")
        ids = [endpoint.node_id for endpoint in endpoints]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate node IDs are not allowed")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("timeout must be positive")
        self.identity_document = dict(identity_document)
        self.one_id = identity_document["one_id"]
        self.controller_key = controller_key
        self.endpoints = tuple(endpoints)
        self.endpoint_provider = endpoint_provider
        self.trusted_node_keys = dict(trusted_node_keys or {})
        self.connector = connector or connect_ai_agent_session
        self.timeout = float(timeout)
        self.session: AgentPersistentSession | None = None
        self.active_node_id: str | None = None
        if message_store is not None and not isinstance(message_store, AgentReliableMessageStore):
            raise ValueError("message_store must be an AgentReliableMessageStore")
        if message_store is None and message_streams:
            raise ValueError("message streams require a durable message store")
        if message_store is not None and (not message_streams
                or any(not isinstance(stream, str) or not stream for stream in message_streams)
                or len(set(message_streams)) != len(message_streams)):
            raise ValueError("message recovery requires unique non-empty streams")
        if isinstance(message_min_replicas, bool) or not isinstance(message_min_replicas, int) or message_min_replicas < 2:
            raise ValueError("message_min_replicas must be at least two")
        if isinstance(message_batch_size, bool) or not isinstance(message_batch_size, int) or not 1 <= message_batch_size <= 100:
            raise ValueError("message_batch_size must be between 1 and 100")
        self.message_store = message_store
        self.message_streams = tuple(message_streams)
        self.message_min_replicas = message_min_replicas
        self.message_batch_size = message_batch_size
        self.last_message_recovery: dict[str, Any] = {"streams": {}, "delivered": 0}
        self.last_errors: dict[str, str] = {}

    def configure_message_recovery(self, store: AgentReliableMessageStore,
                                   streams: Sequence[str]) -> None:
        """Attach the durable local queue used automatically on every node connection."""
        if self.session is not None:
            raise ValueError("message recovery must be configured before connecting")
        if not isinstance(store, AgentReliableMessageStore):
            raise ValueError("message recovery requires an AgentReliableMessageStore")
        if (not streams or any(not isinstance(stream, str) or not stream for stream in streams)
                or len(set(streams)) != len(streams)):
            raise ValueError("message recovery requires unique non-empty streams")
        self.message_store = store
        self.message_streams = tuple(streams)

    async def connect(self, exclude: set[str] | None = None) -> AgentPersistentSession:
        excluded = exclude or set()
        errors = {}
        endpoints = list(self.endpoints)
        if self.endpoint_provider is not None:
            try:
                discovered = await self.endpoint_provider()
                if not isinstance(discovered, Sequence):
                    raise AgentHandshakeError("discovery provider returned an invalid endpoint list")
                for endpoint in discovered:
                    pinned = self.trusted_node_keys.get(endpoint.node_id) if isinstance(endpoint, AgentNodeEndpoint) else None
                    if (pinned is None or raw_public_key_bytes(endpoint.public_key) != raw_public_key_bytes(pinned)):
                        errors[getattr(endpoint, "node_id", "unknown")] = "discovery endpoint is not pinned"
                        continue
                    endpoints.insert(0, endpoint)
            except Exception as exc:
                errors["discovery"] = type(exc).__name__ + ": " + str(exc)[:160]
        unique = {}
        for endpoint in endpoints:
            if endpoint.node_id not in unique:
                unique[endpoint.node_id] = endpoint
        for endpoint in unique.values():
            if endpoint.node_id in excluded:
                continue
            try:
                session = await self.connector(
                    endpoint.host, endpoint.port, self.identity_document,
                    self.controller_key, endpoint.node_id, endpoint.public_key,
                    ssl_context=endpoint.ssl_context, timeout=self.timeout,
                )
                admitted_one_id = session.admission.get("one_id")
                if admitted_one_id != self.one_id:
                    await session.close()
                    raise AgentHandshakeError("failover node admitted a different ONE ID")
                self.session = session
                self.active_node_id = endpoint.node_id
                try:
                    await self._recover_message_queues(session)
                except Exception as exc:
                    errors[endpoint.node_id] = "message recovery failed: " + type(exc).__name__ + ": " + str(exc)[:160]
                    self.session = None
                    self.active_node_id = None
                    try:
                        await session.close()
                    except Exception:
                        pass
                    continue
                self.last_errors = errors
                return session
            except Exception as exc:
                errors[endpoint.node_id] = type(exc).__name__ + ": " + str(exc)[:160]
        self.last_errors = errors
        self.session = None
        self.active_node_id = None
        raise AgentHandshakeError("no trusted node admitted this ONE ID; " +
                                  "; ".join(f"{key}={value}" for key, value in errors.items()))

    async def _recover_message_queues(self, session: AgentPersistentSession) -> None:
        """Restore replicated queues and resume durable delivery on every new node session.

        The node export is imported into the local durable inbox first. Replicated
        inbox records are then promoted to an outbox and forwarded through the new
        admitted session. A local ACK is written only after the node confirms the
        exact sequence/hash has reached its configured durable replication quorum.
        """
        if self.message_store is None:
            return
        summary: dict[str, Any] = {"streams": {}, "delivered": 0}
        for stream in self.message_streams:
            imported = 0
            after_sequence = 0
            while True:
                batch = await session.export_messages(
                    stream, after_sequence=after_sequence, limit=self.message_batch_size)
                if not batch:
                    break
                if any(not isinstance(item, Mapping)
                       or item.get("one_id") != self.one_id
                       or item.get("stream_id") != stream
                       for item in batch):
                    raise AgentHandshakeError("recovered message batch crosses ONE ID or stream boundary")
                result = self.message_store.import_batch(list(batch))
                imported += result["accepted"]
                next_after = max(item["sequence"] for item in batch)
                if next_after <= after_sequence:
                    raise AgentHandshakeError("message recovery export did not advance its sequence cursor")
                after_sequence = next_after
                if len(batch) < self.message_batch_size:
                    break

            promoted = self.message_store.promote_replica_to_outbox(self.one_id, stream)
            delivered = 0
            for message in self.message_store.pending(
                    self.one_id, stream, limit=self.message_batch_size):
                receipt = await session.replicate_messages(
                    [message], min_replicas=self.message_min_replicas)
                if (not isinstance(receipt, Mapping)
                        or receipt.get("accepted") != 1
                        or receipt.get("replica_acks", 0) < self.message_min_replicas
                        or receipt.get("durable") is not True
                        or receipt.get("last_sequence") != message["sequence"]):
                    raise AgentHandshakeError("failover delivery did not reach the durable replica quorum")
                self.message_store.acknowledge(
                    self.one_id, stream, message["sequence"], message["payload_hash"])
                delivered += 1
            summary["streams"][stream] = {
                "imported": imported, "promoted": promoted["promoted"],
                "delivered": delivered, "next_sequence": promoted["next_sequence"]}
            summary["delivered"] += delivered
        self.last_message_recovery = summary

    async def recover(self) -> AgentPersistentSession:
        """Discard failed node-local session and establish a fresh session elsewhere."""
        failed_node = self.active_node_id
        old_session = self.session
        self.session = None
        self.active_node_id = None
        if old_session is not None:
            try:
                await old_session.close()
            except Exception:
                pass
        exclusions = {failed_node} if failed_node else set()
        try:
            return await self.connect(exclude=exclusions)
        except AgentHandshakeError:
            # Retry all trusted nodes once; the prior node may have recovered.
            return await self.connect()

    async def ping_or_recover(self) -> AgentPersistentSession:
        if self.session is None:
            return await self.connect()
        try:
            await self.session.ping(timeout=self.timeout)
            return self.session
        except Exception:
            return await self.recover()

    async def maintain(self, interval_seconds: float = 10,
                       stop_event: asyncio.Event | None = None) -> None:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        stop = stop_event or asyncio.Event()
        if self.session is None:
            await self.connect()
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval_seconds)
                break
            except asyncio.TimeoutError:
                await self.ping_or_recover()

    async def close(self) -> None:
        session, self.session = self.session, None
        self.active_node_id = None
        if session is not None:
            await session.close()
