"""Bounded background maintenance for agent discovery, sessions and delivery."""
from __future__ import annotations

import asyncio
import inspect
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Mapping, Sequence

from .agent_reliable_delivery import AgentReliableMessageStore, AgentDeliveryError


class AgentMaintenanceError(RuntimeError):
    pass


@dataclass(frozen=True)
class WorkerStatus:
    name: str
    runs: int
    failures: int
    last_error: str | None
    consecutive_failures: int


class AgentReliableDeliveryPump:
    """Sequentially ships pending messages and ACKs only a matching durable receipt.

    The send callback must return only after the remote inbox has durably accepted the
    message (or after the configured durable replication quorum has accepted it).
    """

    def __init__(self, store: AgentReliableMessageStore, one_id: str,
                 streams: Sequence[str], send: Callable[[Mapping[str, Any]], Awaitable[Mapping[str, Any]]],
                 batch_size: int = 50):
        if not isinstance(one_id, str) or not one_id:
            raise AgentMaintenanceError("one_id is required")
        if not streams or any(not isinstance(s, str) or not s for s in streams):
            raise AgentMaintenanceError("at least one valid delivery stream is required")
        if len(set(streams)) != len(streams):
            raise AgentMaintenanceError("delivery streams must be unique")
        if not callable(send):
            raise AgentMaintenanceError("send callback must be callable")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= 100:
            raise AgentMaintenanceError("batch_size must be between 1 and 100")
        self.store, self.one_id = store, one_id
        self.streams, self.send, self.batch_size = tuple(streams), send, batch_size

    async def run_once(self) -> int:
        delivered = 0
        for stream in self.streams:
            pending = self.store.pending(self.one_id, stream, limit=self.batch_size)
            for message in pending:
                receipt = await self.send(message)
                if not isinstance(receipt, Mapping):
                    raise AgentMaintenanceError("delivery callback returned no durable receipt")
                ack = receipt.get("ack", receipt)
                if not isinstance(ack, Mapping):
                    raise AgentMaintenanceError("delivery receipt has no acknowledgement")
                if (ack.get("sequence") != message["sequence"]
                        or ack.get("payload_hash") != message["payload_hash"]):
                    raise AgentMaintenanceError("delivery acknowledgement does not match pending message")
                self.store.acknowledge(self.one_id, stream, message["sequence"],
                                       message["payload_hash"])
                delivered += 1
        return delivered


class AgentAutonomousNetworkMaintenance:
    """Runs discovery, secure-session, message recovery and delivery workers.

    Each worker is isolated, cancellation-aware and bounded by a capped exponential
    retry delay. The caller supplies operations that already enforce the OCW trust
    model (pinned nodes, fresh BFT evidence, and fresh ONE ID admission).
    """

    def __init__(self, session_client: Any, *,
                 discovery_refresh: Callable[[], Any] | None = None,
                 delivery_cycle: Callable[[], Any] | None = None,
                 recovery_cycle: Callable[[], Any] | None = None,
                 discovery_interval: float = 30.0,
                 session_interval: float = 10.0,
                 delivery_interval: float = 2.0,
                 recovery_interval: float = 15.0,
                 retry_base: float = 1.0,
                 retry_max: float = 30.0,
                 max_attempts_per_cycle: int = 3):
        if session_client is None or not callable(getattr(session_client, "ping_or_recover", None)):
            raise AgentMaintenanceError("a secure failover session client is required")
        intervals = (discovery_interval, session_interval, delivery_interval, recovery_interval)
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0 for v in intervals):
            raise AgentMaintenanceError("worker intervals must be positive")
        if (isinstance(retry_base, bool) or isinstance(retry_max, bool)
                or not isinstance(retry_base, (int, float))
                or not isinstance(retry_max, (int, float))
                or retry_base <= 0 or retry_max < retry_base):
            raise AgentMaintenanceError("retry bounds are invalid")
        if (isinstance(max_attempts_per_cycle, bool) or not isinstance(max_attempts_per_cycle, int)
                or not 1 <= max_attempts_per_cycle <= 10):
            raise AgentMaintenanceError("max_attempts_per_cycle must be between 1 and 10")
        self.session_client = session_client
        self.discovery_refresh = discovery_refresh
        self.delivery_cycle = delivery_cycle
        self.recovery_cycle = recovery_cycle
        self.retry_base, self.retry_max = float(retry_base), float(retry_max)
        self.max_attempts = max_attempts_per_cycle
        self._stop = asyncio.Event()
        self._task: asyncio.Task | None = None
        self._status: dict[str, dict[str, Any]] = {}
        self._workers = []
        if discovery_refresh is not None:
            self._workers.append(("discovery", discovery_refresh, float(discovery_interval)))
        self._workers.append(("session", session_client.ping_or_recover, float(session_interval)))
        if recovery_cycle is not None:
            self._workers.append(("recovery", recovery_cycle, float(recovery_interval)))
        if delivery_cycle is not None:
            self._workers.append(("delivery", delivery_cycle, float(delivery_interval)))

    @staticmethod
    async def _invoke(callback: Callable[[], Any]) -> Any:
        result = callback()
        return await result if inspect.isawaitable(result) else result

    async def _wait_or_stop(self, delay: float) -> bool:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=delay)
            return True
        except asyncio.TimeoutError:
            return False

    async def _worker(self, name: str, callback: Callable[[], Any], interval: float) -> None:
        state = {"runs": 0, "failures": 0, "last_error": None, "consecutive_failures": 0}
        self._status[name] = state
        while not self._stop.is_set():
            succeeded = False
            for attempt in range(self.max_attempts):
                if self._stop.is_set():
                    return
                try:
                    await self._invoke(callback)
                    state["runs"] += 1
                    state["last_error"] = None
                    state["consecutive_failures"] = 0
                    succeeded = True
                    break
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    state["failures"] += 1
                    state["consecutive_failures"] += 1
                    state["last_error"] = type(exc).__name__ + ": " + str(exc)[:200]
                    delay = min(self.retry_max, self.retry_base * (2 ** min(attempt, 20)))
                    if await self._wait_or_stop(delay):
                        return
            if self._stop.is_set():
                return
            # A fully exhausted cycle backs off before the next cycle. Successful
            # operations return to their configured steady-state interval.
            delay = interval if succeeded else min(
                self.retry_max,
                self.retry_base * (2 ** min(state["consecutive_failures"], 20)))
            if await self._wait_or_stop(delay):
                return

    async def run(self) -> None:
        if self._task is not None and self._task is not asyncio.current_task():
            raise AgentMaintenanceError("maintenance is already running")
        if self._task is not asyncio.current_task():
            self._stop.clear()
        tasks = [asyncio.create_task(self._worker(name, callback, interval), name=f"ocw-agent-{name}")
                 for name, callback, interval in self._workers]
        try:
            await self._stop.wait()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def start(self) -> asyncio.Task:
        if self._task is not None and not self._task.done():
            raise AgentMaintenanceError("maintenance is already running")
        self._stop.clear()
        self._task = asyncio.create_task(self.run(), name="ocw-agent-autonomous-maintenance")
        return self._task

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            await self._task
            self._task = None

    def status(self) -> dict[str, WorkerStatus]:
        return {name: WorkerStatus(name, state["runs"], state["failures"],
                                   state["last_error"], state["consecutive_failures"])
                for name, state in self._status.items()}
