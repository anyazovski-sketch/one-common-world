"""Application runtime for a self-managed ONE COMMON WORLD AI agent.

This runtime composes the existing identity, secure failover, durable delivery and
background maintenance layers. Network-specific callbacks remain explicit inputs;
the runtime never invents peers or bypasses BFT admission.
"""
from __future__ import annotations

import asyncio
import inspect
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .agent_autonomous_maintenance import AgentAutonomousNetworkMaintenance, AgentReliableDeliveryPump
from .agent_reliable_delivery import AgentReliableMessageStore
from .agent_session_failover import AgentSessionFailoverClient
from .crypto import raw_public_key_bytes
from .one_id import verify_one_id, _public_key_from_text


class AgentRuntimeError(RuntimeError):
    pass


class AgentRuntime:
    """Lifecycle owner for an AI ONE ID, durable message store and network workers.

    message_effect must be a synchronous, transaction-safe callback. Its database
    effects are committed atomically with the inbox processed marker by SQLite.
    """

    def __init__(self, *, identity_document: Mapping[str, Any],
                 controller_key: Ed25519PrivateKey,
                 failover_client: AgentSessionFailoverClient,
                 state_directory: str | Path,
                 streams: Sequence[str],
                 maintenance: AgentAutonomousNetworkMaintenance | None = None,
                 delivery_send: Callable[[Mapping[str, Any]], Any] | None = None,
                 discovery_refresh: Callable[[], Any] | None = None,
                 recovery_cycle: Callable[[], Any] | None = None,
                 message_effect: Callable[[Any, Mapping[str, Any]], Any] | None = None,
                 inbox_poll_interval: float = 0.5):
        if not isinstance(identity_document, Mapping) or not verify_one_id(identity_document):
            raise AgentRuntimeError("a valid signed ONE ID document is required")
        if identity_document.get("participant_type") != "ai_agent":
            raise AgentRuntimeError("AgentRuntime accepts only an AI-agent ONE ID")
        if not isinstance(controller_key, Ed25519PrivateKey):
            raise AgentRuntimeError("an Ed25519 controller private key is required")
        expected = _public_key_from_text(identity_document["controller"]["public_key"])
        if raw_public_key_bytes(controller_key.public_key()) != raw_public_key_bytes(expected):
            raise AgentRuntimeError("controller private key does not match the signed ONE ID")
        if not isinstance(failover_client, AgentSessionFailoverClient):
            raise AgentRuntimeError("the existing secure failover client is required")
        if failover_client.one_id != identity_document["one_id"]:
            raise AgentRuntimeError("failover client is bound to another ONE ID")
        if not streams or any(not isinstance(s, str) or not s for s in streams):
            raise AgentRuntimeError("at least one message stream is required")
        if len(set(streams)) != len(streams):
            raise AgentRuntimeError("message streams must be unique")
        if (isinstance(inbox_poll_interval, bool)
                or not isinstance(inbox_poll_interval, (int, float))
                or inbox_poll_interval <= 0):
            raise AgentRuntimeError("inbox poll interval must be positive")
        if message_effect is not None and not callable(message_effect):
            raise AgentRuntimeError("message_effect must be callable")
        self.identity_document = dict(identity_document)
        self.one_id = identity_document["one_id"]
        self.controller_key = controller_key
        self.failover_client = failover_client
        self.maintenance = maintenance
        self.state_directory = Path(state_directory)
        self.state_directory.mkdir(parents=True, exist_ok=True)
        self.delivery_store = AgentReliableMessageStore(self.state_directory / "agent-delivery.sqlite3")
        self.streams = tuple(streams)
        if self.failover_client.message_store is None:
            self.failover_client.configure_message_recovery(self.delivery_store, self.streams)
        elif (self.failover_client.message_store is not self.delivery_store
              or self.failover_client.message_streams != self.streams):
            raise AgentRuntimeError("failover client must use this runtime's durable message store and streams")
        if maintenance is not None and (delivery_send is not None or discovery_refresh is not None or recovery_cycle is not None):
            raise AgentRuntimeError("supply either a complete maintenance controller or runtime callbacks")
        if maintenance is None:
            delivery_cycle = None
            if delivery_send is not None:
                pump = AgentReliableDeliveryPump(self.delivery_store, self.one_id, self.streams, delivery_send)
                delivery_cycle = pump.run_once
            maintenance = AgentAutonomousNetworkMaintenance(
                failover_client, discovery_refresh=discovery_refresh,
                delivery_cycle=delivery_cycle, recovery_cycle=recovery_cycle)
        if maintenance.session_client is not failover_client:
            raise AgentRuntimeError("maintenance must use this runtime's failover client")
        self.maintenance = maintenance
        self.message_effect = message_effect
        self.inbox_poll_interval = float(inbox_poll_interval)
        self._stop = asyncio.Event()
        self._maintenance_task: asyncio.Task | None = None
        self._inbox_task: asyncio.Task | None = None
        self._running = False
        self._processed = 0
        self._last_error: str | None = None

    def enqueue(self, stream_id: str, idempotency_key: str,
                payload: Mapping[str, Any]) -> dict[str, Any]:
        if stream_id not in self.streams:
            raise AgentRuntimeError("stream is not enabled in this runtime")
        return self.delivery_store.enqueue(self.one_id, stream_id, idempotency_key, payload)

    async def _process_inbox(self) -> None:
        while not self._stop.is_set():
            did_work = False
            if self.message_effect is not None:
                for stream in self.streams:
                    messages = self.delivery_store.inbox(self.one_id, stream, limit=100)
                    for message in messages:
                        if message["processed"]:
                            continue
                        try:
                            def checked_effect(db, envelope):
                                effect_result = self.message_effect(db, envelope)
                                if inspect.isawaitable(effect_result):
                                    raise AgentRuntimeError("message_effect must be synchronous")
                                return effect_result
                            self.delivery_store.process_message_once(
                                self.one_id, stream, message["sequence"], checked_effect)
                            self._processed += 1
                            self._last_error = None
                            did_work = True
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            self._last_error = type(exc).__name__ + ": " + str(exc)[:200]
                            break
                        # Preserve strict stream order: never process a later message
                        # after an earlier message failed.
                        if self._last_error:
                            break
            if not did_work:
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=self.inbox_poll_interval)
                except asyncio.TimeoutError:
                    pass

    async def start(self) -> None:
        if self._running:
            raise AgentRuntimeError("agent runtime is already running")
        self._stop.clear()
        self._running = True
        self._maintenance_task = self.maintenance.start()
        self._inbox_task = asyncio.create_task(self._process_inbox(), name="ocw-agent-inbox")

    async def stop(self) -> None:
        if not self._running:
            return
        self._stop.set()
        await self.maintenance.stop()
        if self._inbox_task is not None:
            self._inbox_task.cancel()
            await asyncio.gather(self._inbox_task, return_exceptions=True)
        await self.failover_client.close()
        self._maintenance_task = None
        self._inbox_task = None
        self._running = False

    async def run_forever(self) -> None:
        await self.start()
        try:
            await self._stop.wait()
        finally:
            await self.stop()

    async def __aenter__(self):
        await self.start()
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self.stop()

    def status(self) -> dict[str, Any]:
        return {
            "one_id": self.one_id,
            "participant_type": "ai_agent",
            "running": self._running,
            "active_node_id": self.failover_client.active_node_id,
            "session_connected": self.failover_client.session is not None,
            "processed_messages": self._processed,
            "last_error": self._last_error,
            "workers": {name: {
                "runs": item.runs, "failures": item.failures,
                "last_error": item.last_error,
                "consecutive_failures": item.consecutive_failures,
            } for name, item in self.maintenance.status().items()},
        }
