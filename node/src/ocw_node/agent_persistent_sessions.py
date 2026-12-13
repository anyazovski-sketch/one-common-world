"""Persistent AI-agent session leases with fail-closed BFT revalidation."""
from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone


class AgentSessionError(ValueError):
    """Persistent AI-agent session is invalid or no longer authorized."""


@dataclass
class _Session:
    session_id: str
    one_id: str
    credential_revision: int | None
    writer: object
    last_seen: float


class AgentSessionManager:
    """Tracks live transports and closes them on revocation, expiry or stale state."""

    def __init__(self, authorize, lease_seconds: int = 45,
                 revalidation_interval: float = 5.0):
        if not callable(authorize):
            raise ValueError("authorize callback must be callable")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 10 <= lease_seconds <= 300:
            raise ValueError("session lease must be between 10 and 300 seconds")
        if isinstance(revalidation_interval, bool) or not isinstance(revalidation_interval, (int, float)) or not 1 <= revalidation_interval <= lease_seconds / 2:
            raise ValueError("invalid session revalidation interval")
        self.authorize = authorize
        self.lease_seconds = lease_seconds
        self.revalidation_interval = float(revalidation_interval)
        self._sessions: dict[str, _Session] = {}
        self._lock = asyncio.Lock()
        self._stopping = asyncio.Event()

    async def register(self, one_id: str, credential_revision: int | None, writer) -> str:
        if not isinstance(one_id, str) or not one_id:
            raise AgentSessionError("invalid ONE ID")
        if credential_revision is not None and (isinstance(credential_revision, bool)
                or not isinstance(credential_revision, int) or credential_revision < 0):
            raise AgentSessionError("invalid credential revision")
        session_id = secrets.token_urlsafe(32)
        async with self._lock:
            self._sessions[session_id] = _Session(
                session_id, one_id, credential_revision, writer,
                asyncio.get_running_loop().time())
        return session_id

    async def touch(self, session_id: str) -> None:
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                raise AgentSessionError("unknown or terminated session")
            session.last_seen = asyncio.get_running_loop().time()

    async def remove(self, session_id: str) -> None:
        async with self._lock:
            self._sessions.pop(session_id, None)

    async def close_session(self, session_id: str, reason: str = "session terminated") -> bool:
        async with self._lock:
            session = self._sessions.pop(session_id, None)
        if session is None:
            return False
        try:
            session.writer.close()
        except Exception:
            pass
        return True

    async def revalidate_once(self) -> dict:
        now = asyncio.get_running_loop().time()
        async with self._lock:
            snapshot = list(self._sessions.values())
        closed = []
        for session in snapshot:
            expired = now - session.last_seen > self.lease_seconds
            if expired:
                await self.close_session(session.session_id, "lease expired")
                closed.append(session.session_id)
                continue
            try:
                await self.authorize(session.one_id, session.credential_revision)
            except Exception:
                await self.close_session(session.session_id, "BFT admission revoked or stale")
                closed.append(session.session_id)
        return {"checked": len(snapshot), "closed": closed, "active": len(snapshot) - len(closed)}

    async def run_forever(self) -> None:
        self._stopping.clear()
        while not self._stopping.is_set():
            await self.revalidate_once()
            try:
                await asyncio.wait_for(self._stopping.wait(), timeout=self.revalidation_interval)
            except asyncio.TimeoutError:
                pass

    def stop(self) -> None:
        self._stopping.set()

    async def close_all(self) -> None:
        async with self._lock:
            session_ids = list(self._sessions)
        for session_id in session_ids:
            await self.close_session(session_id, "node shutdown")

    @property
    def active_count(self) -> int:
        return len(self._sessions)
