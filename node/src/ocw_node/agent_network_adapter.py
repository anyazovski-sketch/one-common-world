"""Agent-facing P2P API adapter over authenticated persistent ONE ID sessions.

The adapter never signs node-to-node envelopes as an agent. It uses the node-issued
persistent session and the node's scoped agent API, preserving admission checks.
"""
from __future__ import annotations

from typing import Any, Mapping

from .agent_reliable_delivery import AgentReliableMessageStore


class AgentNetworkAdapterError(RuntimeError):
    pass


class AgentSessionNetworkAdapter:
    def __init__(self, *, one_id: str, streams: tuple[str, ...] | list[str],
                 store: AgentReliableMessageStore, session_client: Any,
                 discovery_accept=None, discovery=None, batch_size: int = 100,
                 identity_document: Mapping[str, Any] | None = None,
                 device_credential: Mapping[str, Any] | None = None):
        if not isinstance(one_id, str) or not one_id:
            raise AgentNetworkAdapterError("ONE ID is required")
        if not streams or len(set(streams)) != len(streams):
            raise AgentNetworkAdapterError("unique message streams are required")
        if not callable(getattr(session_client, "ping_or_recover", None)):
            raise AgentNetworkAdapterError("secure failover client is required")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= 100:
            raise AgentNetworkAdapterError("batch size must be 1..100")
        self.one_id, self.streams, self.store = one_id, tuple(streams), store
        self.session_client, self.discovery_accept = session_client, discovery_accept
        self.discovery = discovery
        if discovery is not None:
            if not callable(getattr(discovery, "accept", None)) or not callable(getattr(discovery, "endpoint_candidates", None)):
                raise AgentNetworkAdapterError("discovery must provide signed-advertisement acceptance and BFT endpoint candidates")
            contexts = {item.node_id: item.ssl_context for item in getattr(session_client, "endpoints", ())}
            session_client.endpoint_provider = lambda: discovery.endpoint_candidates(contexts)
        self.identity_document = dict(identity_document) if identity_document is not None else None
        self.device_credential = dict(device_credential) if device_credential is not None else None
        if any(stream.startswith("device-history:") for stream in self.streams):
            if (self.identity_document is None or self.identity_document.get("one_id") != one_id
                    or self.device_credential is None
                    or self.device_credential.get("one_id") != one_id):
                raise AgentNetworkAdapterError("device-history streams require the current ONE ID document and device credential")
        self.batch_size = batch_size
        self.last_discovery_count = 0

    def _session(self):
        session = self.session_client.session
        if session is None or session.closed:
            raise AgentNetworkAdapterError("agent has no admitted persistent P2P session")
        if session.admission.get("one_id") != self.one_id:
            raise AgentNetworkAdapterError("active P2P session belongs to another ONE ID")
        return session

    async def refresh_discovery(self) -> int:
        records = await self._session().discover_nodes()
        if len(records) > 256:
            raise AgentNetworkAdapterError("discovery response exceeds the record limit")
        accepted = 0
        for record in records:
            if not isinstance(record, Mapping):
                continue
            try:
                if self.discovery is not None:
                    self.discovery.accept(record.get("advertisement"), record.get("bft_tip"))
                    accepted += 1
                elif self.discovery_accept is not None:
                    self.discovery_accept(record)
                    accepted += 1
            except Exception:
                continue
        self.last_discovery_count = accepted
        return accepted

    async def send_message(self, message: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(message, Mapping) or message.get("one_id") != self.one_id:
            raise AgentNetworkAdapterError("outgoing message is not bound to this ONE ID")
        stream = message.get("stream_id")
        if stream not in self.streams:
            raise AgentNetworkAdapterError("outgoing stream is not enabled")
        result = await self._session().replicate_messages([message], min_replicas=2)
        if (result.get("accepted") != 1 or result.get("replica_acks", 0) < 2
                or result.get("durable") is not True
                or result.get("last_sequence") != message.get("sequence")):
            raise AgentNetworkAdapterError("two-node replication quorum did not durably accept the exact message sequence")
        # The node's SQLite inbox has accepted the exact message. Echo the
        # sequence/hash receipt so the local outbox can safely acknowledge it.
        return {"ack": {"sequence": message["sequence"],
                        "payload_hash": message["payload_hash"]}}

    async def delivery_cycle(self) -> int:
        sent = 0
        for stream in self.streams:
            pending = self.store.pending(self.one_id, stream, limit=self.batch_size)
            for message in pending:
                await self.send_message(message)
                self.store.acknowledge(self.one_id, stream,
                                       message["sequence"], message["payload_hash"])
                sent += 1
        return sent

    async def recovery_cycle(self) -> int:
        imported = 0
        session = self._session()
        for stream in self.streams:
            existing = self.store.inbox(self.one_id, stream, limit=500)
            after = max((item["sequence"] for item in existing), default=0)
            messages = await session.export_messages(
                stream, after_sequence=after, limit=self.batch_size,
                identity_document=self.identity_document if stream.startswith("device-history:") else None,
                device_credential=self.device_credential if stream.startswith("device-history:") else None)
            if not messages:
                continue
            if any(item.get("one_id") != self.one_id or item.get("stream_id") != stream
                   for item in messages):
                raise AgentNetworkAdapterError("recovered batch crosses ONE ID or stream boundary")
            result = self.store.import_batch(messages)
            imported += result["accepted"]
        return imported
