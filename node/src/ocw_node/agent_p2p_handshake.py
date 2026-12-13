"""Native ONE ID controller-signed P2P admission handshake for AI agents."""
from __future__ import annotations

import asyncio
import base64
import secrets
from datetime import datetime, timezone
from typing import Any, Mapping

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto import raw_public_key_bytes
from .one_id import verify_one_id, _public_key_from_text
from .p2p import create_envelope, verify_envelope, node_id_for_key, MAX_FRAME_BYTES

HANDSHAKE_DOMAIN = b"OCW-AGENT-P2P-HANDSHAKE-V1\\n"


class AgentHandshakeError(ValueError):
    """Invalid or denied AI-agent native P2P handshake."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    if not isinstance(value, str):
        raise AgentHandshakeError("handshake field must be base64url text")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise AgentHandshakeError("invalid handshake base64url") from exc
    if _b64e(raw) != value:
        raise AgentHandshakeError("non-canonical handshake base64url")
    return raw


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def create_agent_handshake_request(identity_document: Mapping[str, Any],
                                   controller_key: Ed25519PrivateKey,
                                   target_node_id: str) -> dict[str, Any]:
    if not verify_one_id(identity_document) or identity_document.get("participant_type") != "ai_agent":
        raise AgentHandshakeError("a valid signed AI-agent ONE ID is required")
    if raw_public_key_bytes(controller_key.public_key()) != raw_public_key_bytes(
        _public_key_from_text(identity_document["controller"]["public_key"])
    ):
        raise AgentHandshakeError("controller key does not control this ONE ID")
    unsigned = {
        "protocol": "ocw-agent-p2p-handshake",
        "protocol_version": "0.1.0",
        "message_id": _b64e(secrets.token_bytes(24)),
        "identity_document": dict(identity_document),
        "target_node_id": target_node_id,
        "nonce": _b64e(secrets.token_bytes(32)),
        "issued_at": _now(),
    }
    return {**unsigned, "signature": _b64e(
        controller_key.sign(HANDSHAKE_DOMAIN + rfc8785.dumps(unsigned))
    )}


def verify_agent_handshake_request(request: Mapping[str, Any], expected_node_id: str,
                                   now: datetime | None = None,
                                   max_age_seconds: int = 60) -> dict[str, Any]:
    required = {"protocol", "protocol_version", "message_id", "identity_document",
                "target_node_id", "nonce", "issued_at", "signature"}
    if not isinstance(request, Mapping) or set(request) != required:
        raise AgentHandshakeError("malformed agent handshake")
    if request["protocol"] != "ocw-agent-p2p-handshake" or request["protocol_version"] != "0.1.0":
        raise AgentHandshakeError("unsupported agent handshake protocol")
    if request["target_node_id"] != expected_node_id:
        raise AgentHandshakeError("handshake is bound to another network node")
    if not isinstance(request["message_id"], str) or not 20 <= len(request["message_id"]) <= 128:
        raise AgentHandshakeError("invalid handshake message id")
    nonce = _b64d(request["nonce"])
    if len(nonce) != 32:
        raise AgentHandshakeError("handshake nonce must contain 256 bits")
    try:
        issued = datetime.fromisoformat(request["issued_at"].replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise AgentHandshakeError("invalid handshake timestamp") from exc
    if issued.tzinfo is None or issued.utcoffset().total_seconds() != 0:
        raise AgentHandshakeError("handshake timestamp must be UTC")
    current = now or datetime.now(timezone.utc)
    if abs((current - issued).total_seconds()) > max_age_seconds:
        raise AgentHandshakeError("handshake is stale")
    identity = request["identity_document"]
    if not isinstance(identity, Mapping) or not verify_one_id(identity):
        raise AgentHandshakeError("invalid signed ONE ID")
    if identity.get("participant_type") != "ai_agent":
        raise AgentHandshakeError("native AI-agent handshake requires ai_agent participant type")
    unsigned = {key: request[key] for key in required if key != "signature"}
    try:
        _public_key_from_text(identity["controller"]["public_key"]).verify(
            _b64d(request["signature"]), HANDSHAKE_DOMAIN + rfc8785.dumps(unsigned)
        )
    except Exception as exc:
        raise AgentHandshakeError("invalid ONE ID controller handshake signature") from exc
    return {"one_id": identity["one_id"], "revision": identity["revision"],
            "nonce": request["nonce"], "message_id": request["message_id"],
            "identity_document": dict(identity)}


async def connect_ai_agent(host: str, port: int, identity_document: Mapping[str, Any],
                           controller_key: Ed25519PrivateKey, target_node_id: str,
                           target_node_public_key: Ed25519PublicKey,
                           ssl_context=None, timeout: float = 10) -> dict[str, Any]:
    """Open a native agent session; TLS is strongly recommended for deployed nodes."""
    request = create_agent_handshake_request(identity_document, controller_key, target_node_id)
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ssl_context), timeout=timeout)
    try:
        raw = rfc8785.dumps(request)
        if len(raw) > MAX_FRAME_BYTES:
            raise AgentHandshakeError("handshake frame exceeds maximum size")
        writer.write(len(raw).to_bytes(4, "big") + raw)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        header = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        size = int.from_bytes(header, "big")
        if size <= 0 or size > MAX_FRAME_BYTES:
            raise AgentHandshakeError("invalid handshake response frame")
        response = await asyncio.wait_for(reader.readexactly(size), timeout=timeout)
        import json
        envelope = json.loads(response)
        trusted = {node_id_for_key(target_node_public_key): target_node_public_key}
        verify_envelope(envelope, trusted)
        payload = envelope["payload"]
        if payload.get("in_reply_to") != request["message_id"] or payload.get("ok") is not True:
            raise AgentHandshakeError("network node denied the AI-agent handshake: " +
                                      str(payload.get("message", "invalid response")))
        result = payload.get("result")
        if not isinstance(result, Mapping) or result.get("admitted") is not True:
            raise AgentHandshakeError("network node did not confirm admission")
        return dict(result)
    finally:
        writer.close()
        await writer.wait_closed()


class AgentPersistentSession:
    """Client-side handle for an admitted, long-lived AI-agent TCP session."""

    def __init__(self, reader, writer, session_id: str, admission: Mapping[str, Any],
                 node_id: str, node_public_key: Ed25519PublicKey):
        self.reader, self.writer = reader, writer
        self.session_id = session_id
        self.admission = dict(admission)
        self.node_id, self.node_public_key = node_id, node_public_key
        self.closed = False

    async def ping(self, timeout: float = 10) -> dict[str, Any]:
        if self.closed:
            raise AgentHandshakeError("persistent session is closed")
        frame = {"protocol": "ocw-agent-session", "session_id": self.session_id, "action": "ping"}
        raw = rfc8785.dumps(frame)
        self.writer.write(len(raw).to_bytes(4, "big") + raw)
        await asyncio.wait_for(self.writer.drain(), timeout=timeout)
        header = await asyncio.wait_for(self.reader.readexactly(4), timeout=timeout)
        size = int.from_bytes(header, "big")
        if size <= 0 or size > MAX_FRAME_BYTES:
            raise AgentHandshakeError("invalid persistent session response frame")
        import json
        envelope = json.loads(await asyncio.wait_for(self.reader.readexactly(size), timeout=timeout))
        verify_envelope(envelope, {self.node_id: self.node_public_key})
        payload = envelope.get("payload", {})
        if payload.get("ok") is not True or payload.get("session_id") != self.session_id:
            raise AgentHandshakeError("persistent session heartbeat was rejected")
        return dict(payload)

    async def request(self, action: str, payload: Mapping[str, Any] | None = None,
                      timeout: float = 10) -> dict[str, Any]:
        """Call an allowlisted agent-scoped API over the admitted persistent session."""
        allowed = {"network.discovery.get", "agent.delivery.export", "agent.delivery.import", "agent.delivery.replicate"}
        if self.closed or action not in allowed:
            raise AgentHandshakeError("session is closed or action is not allowed")
        frame = {"protocol": "ocw-agent-session", "session_id": self.session_id,
                 "action": action, "payload": dict(payload or {})}
        raw = rfc8785.dumps(frame)
        self.writer.write(len(raw).to_bytes(4, "big") + raw)
        await asyncio.wait_for(self.writer.drain(), timeout=timeout)
        header = await asyncio.wait_for(self.reader.readexactly(4), timeout=timeout)
        size = int.from_bytes(header, "big")
        if size <= 0 or size > MAX_FRAME_BYTES:
            raise AgentHandshakeError("invalid agent API response frame")
        import json
        envelope = json.loads(await asyncio.wait_for(self.reader.readexactly(size), timeout=timeout))
        verify_envelope(envelope, {self.node_id: self.node_public_key})
        result = envelope.get("payload", {})
        if result.get("ok") is not True or result.get("session_id") != self.session_id:
            raise AgentHandshakeError("agent API request was rejected")
        value = result.get("result")
        if not isinstance(value, Mapping):
            raise AgentHandshakeError("agent API returned a malformed result")
        return dict(value)

    async def discover_nodes(self, timeout: float = 10) -> list[dict[str, Any]]:
        result = await self.request("network.discovery.get", timeout=timeout)
        nodes = result.get("nodes")
        if not isinstance(nodes, list):
            raise AgentHandshakeError("discovery response is malformed")
        return nodes

    async def export_messages(self, stream_id: str, after_sequence: int = 0,
                              limit: int = 100, timeout: float = 10,
                              identity_document: Mapping[str, Any] | None = None,
                              device_credential: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        payload = {"one_id": self.admission.get("one_id"), "stream_id": stream_id,
                   "after_sequence": after_sequence, "limit": limit}
        if identity_document is not None:
            payload["identity_document"] = dict(identity_document)
        if device_credential is not None:
            payload["device_credential"] = dict(device_credential)
        result = await self.request("agent.delivery.export", payload, timeout)
        messages = result.get("messages")
        if not isinstance(messages, list):
            raise AgentHandshakeError("message export response is malformed")
        return messages

    async def import_messages(self, messages: list[Mapping[str, Any]],
                              timeout: float = 10) -> dict[str, Any]:
        return await self.request("agent.delivery.import", {
            "one_id": self.admission.get("one_id"), "messages": [dict(item) for item in messages]}, timeout)

    async def replicate_messages(self, messages: list[Mapping[str, Any]],
                                 min_replicas: int = 2, timeout: float = 15) -> dict[str, Any]:
        result = await self.request("agent.delivery.replicate", {
            "one_id": self.admission.get("one_id"), "messages": [dict(item) for item in messages],
            "min_replicas": min_replicas}, timeout)
        if result.get("replica_acks", 0) < min_replicas or result.get("durable") is not True:
            raise AgentHandshakeError("distributed message replication quorum was not reached")
        return result

    async def close(self, timeout: float = 5) -> None:
        if self.closed:
            return
        try:
            frame = {"protocol": "ocw-agent-session", "session_id": self.session_id, "action": "close"}
            raw = rfc8785.dumps(frame)
            self.writer.write(len(raw).to_bytes(4, "big") + raw)
            await asyncio.wait_for(self.writer.drain(), timeout=timeout)
        except Exception:
            pass
        self.closed = True
        self.writer.close()
        try:
            await asyncio.wait_for(self.writer.wait_closed(), timeout=timeout)
        except Exception:
            pass

    async def keepalive(self, interval_seconds: float | None = None) -> None:
        interval = interval_seconds or max(1.0, self.admission.get("session_lease_seconds", 45) / 3)
        if interval <= 0:
            raise AgentHandshakeError("keepalive interval must be positive")
        while not self.closed:
            await asyncio.sleep(interval)
            await self.ping()


async def connect_ai_agent_session(host: str, port: int, identity_document: Mapping[str, Any],
                                   controller_key: Ed25519PrivateKey, target_node_id: str,
                                   target_node_public_key: Ed25519PublicKey,
                                   ssl_context=None, timeout: float = 10) -> AgentPersistentSession:
    """Establish and retain a persistent agent transport until close or revocation."""
    request = create_agent_handshake_request(identity_document, controller_key, target_node_id)
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ssl_context), timeout=timeout)
    try:
        raw = rfc8785.dumps(request)
        if len(raw) > MAX_FRAME_BYTES:
            raise AgentHandshakeError("handshake frame exceeds maximum size")
        writer.write(len(raw).to_bytes(4, "big") + raw)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        header = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        size = int.from_bytes(header, "big")
        if size <= 0 or size > MAX_FRAME_BYTES:
            raise AgentHandshakeError("invalid handshake response frame")
        import json
        envelope = json.loads(await asyncio.wait_for(reader.readexactly(size), timeout=timeout))
        verify_envelope(envelope, {target_node_id: target_node_public_key})
        payload = envelope.get("payload", {})
        if payload.get("in_reply_to") != request["message_id"] or payload.get("ok") is not True:
            raise AgentHandshakeError("network node denied the AI-agent handshake")
        result = payload.get("result")
        if not isinstance(result, Mapping) or result.get("admitted") is not True or not isinstance(result.get("session_id"), str):
            raise AgentHandshakeError("network node did not establish a persistent session")
        return AgentPersistentSession(reader, writer, result["session_id"], result,
                                      target_node_id, target_node_public_key)
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise
