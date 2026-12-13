"""Secure multi-node failover for persistent AI-agent sessions.

A failover always performs a fresh ONE ID handshake and BFT admission check.
Session identifiers are node-local and are never transferred between nodes.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .crypto import raw_public_key_bytes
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
                 endpoint_provider=None, trusted_node_keys: Mapping[str, Any] | None = None):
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
        self.last_errors: dict[str, str] = {}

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
                self.last_errors = errors
                return session
            except Exception as exc:
                errors[endpoint.node_id] = type(exc).__name__ + ": " + str(exc)[:160]
        self.last_errors = errors
        self.session = None
        self.active_node_id = None
        raise AgentHandshakeError("no trusted node admitted this ONE ID; " +
                                  "; ".join(f"{key}={value}" for key, value in errors.items()))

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
