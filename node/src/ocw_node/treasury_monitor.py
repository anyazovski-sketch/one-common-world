"""Continuous fail-closed monitoring for the ONE Treasury Ledger."""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from typing import Any


class TreasuryIntegrityError(RuntimeError):
    """Treasury operations are blocked until an independent audit succeeds."""


class TreasuryIntegrityMonitor:
    """Periodically audit local Ledger state against an independent validator quorum.

    The monitor never repairs the Ledger. Any failed audit immediately quarantines
    Treasury operations; a later successful full audit is required to clear it.
    """

    def __init__(self, ledger, audit_provider: Callable[[], Any], *, interval_seconds: float = 30.0):
        if not callable(audit_provider):
            raise ValueError("audit_provider must be callable")
        if (isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float))
                or interval_seconds <= 0):
            raise ValueError("interval_seconds must be positive")
        if ledger is None or not callable(getattr(ledger, "verify_hash_chain", None)):
            raise ValueError("a Treasury Ledger with verify_hash_chain is required")
        self.ledger = ledger
        self.audit_provider = audit_provider
        self.interval_seconds = float(interval_seconds)
        self.status = "unverified"
        self.last_report: dict[str, Any] | None = None
        self.last_error: str | None = None
        self.audit_count = 0
        self._lock = asyncio.Lock()

    @property
    def healthy(self) -> bool:
        return self.status == "healthy"

    def require_healthy(self) -> None:
        if not self.healthy:
            reason = self.last_error or self.status
            raise TreasuryIntegrityError("Treasury integrity is not verified: " + reason)

    async def run_once(self) -> dict[str, Any]:
        async with self._lock:
            self.status = "checking"
            self.audit_count += 1
            try:
                if self.ledger.verify_hash_chain() is not True:
                    raise TreasuryIntegrityError("LOCAL_JOURNAL_HASH_CHAIN_INVALID")
                persistence_check = getattr(self.ledger, "verify_persistence_integrity", None)
                if callable(persistence_check) and persistence_check() is not True:
                    raise TreasuryIntegrityError("DURABLE_JOURNAL_INTEGRITY_INVALID")
                result = self.audit_provider()
                if hasattr(result, "__await__"):
                    result = await result
                if not isinstance(result, Mapping):
                    raise TreasuryIntegrityError("AUDIT_PROVIDER_RESULT_INVALID")
                report = dict(result)
                if report.get("accepted") is not True or report.get("status") != "quorum_consistent":
                    raise TreasuryIntegrityError("INDEPENDENT_QUORUM_" + str(report.get("status", "REJECTED")))
                if report.get("local_match") is not True:
                    raise TreasuryIntegrityError("LOCAL_LEDGER_DIFFERS_FROM_VALIDATOR_QUORUM")
                self.last_report = report
                self.last_error = None
                self.status = "healthy"
                return report
            except Exception as exc:
                self.last_error = f"{type(exc).__name__}: {str(exc)}"[:512]
                self.status = "quarantined"
                raise TreasuryIntegrityError(self.last_error) from exc

    def invalidate(self, reason: str = "MONITOR_STOPPED") -> None:
        self.status = "quarantined"
        self.last_error = str(reason)[:512]

    async def run_forever(self) -> None:
        while True:
            try:
                await self.run_once()
            except TreasuryIntegrityError:
                # Quarantine persists. Only a later independent successful audit
                # can restore Treasury-operation eligibility.
                pass
            await asyncio.sleep(self.interval_seconds)
