"""Automatic lifecycle for quorum-certified ONE Treasury snapshots."""
from __future__ import annotations
import asyncio, inspect, os, shutil, tempfile
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Callable, Mapping
from .treasury_snapshot import read_snapshot, verify_snapshot_certificate

class SnapshotLifecycleError(RuntimeError):
    """Snapshot lifecycle failed closed."""

def _fsync_directory(path: Path) -> None:
    fd = os.open(path, getattr(os, "O_DIRECTORY", 0) | os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)

class TreasurySnapshotScheduler:
    """Orchestrate snapshot creation, BFT certification, distribution and rotation.

    All cadence, freshness and retention policy values are explicit inputs.
    The scheduler never creates consensus authority or changes Ledger balances.
    """
    def __init__(self, ledger, snapshot_path, *, checkpoint_height_provider,
                 certify_snapshot, certificate_verifier, distributor,
                 interval_seconds, max_age_seconds, max_events_since_snapshot,
                 retention_count, integrity_monitor=None):
        for name, callback in (("checkpoint_height_provider", checkpoint_height_provider),
                               ("certify_snapshot", certify_snapshot),
                               ("certificate_verifier", certificate_verifier),
                               ("distributor", distributor)):
            if not callable(callback): raise ValueError(f"{name} must be callable")
        for name, value in (("interval_seconds", interval_seconds), ("max_age_seconds", max_age_seconds)):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise ValueError(f"{name} must be positive")
        if isinstance(max_events_since_snapshot, bool) or not isinstance(max_events_since_snapshot, int) or max_events_since_snapshot < 1:
            raise ValueError("max_events_since_snapshot must be a positive integer")
        if isinstance(retention_count, bool) or not isinstance(retention_count, int) or retention_count < 1:
            raise ValueError("retention_count must be a positive integer")
        if ledger is None or not callable(getattr(ledger, "create_snapshot", None)):
            raise ValueError("Treasury Ledger with create_snapshot is required")
        self.ledger, self.snapshot_path = ledger, Path(snapshot_path)
        self.checkpoint_height_provider, self.certify_snapshot = checkpoint_height_provider, certify_snapshot
        self.certificate_verifier, self.distributor = certificate_verifier, distributor
        self.interval_seconds, self.max_age_seconds = float(interval_seconds), float(max_age_seconds)
        self.max_events_since_snapshot, self.retention_count = max_events_since_snapshot, retention_count
        self.integrity_monitor = integrity_monitor
        self.status, self.last_success_at, self.last_error, self.last_report = "stopped", None, None, None
        self.run_count, self._lock, self._stop = 0, asyncio.Lock(), asyncio.Event()

    async def _call(self, callback, *args):
        result = callback(*args)
        return await result if inspect.isawaitable(result) else result

    def _require_healthy(self):
        if self.integrity_monitor is not None: self.integrity_monitor.require_healthy()
        if callable(getattr(self.ledger, "verify_hash_chain", None)) and self.ledger.verify_hash_chain() is not True:
            raise SnapshotLifecycleError("LOCAL_LEDGER_HASH_CHAIN_INVALID")
        check = getattr(self.ledger, "verify_persistence_integrity", None)
        if callable(check) and check() is not True:
            raise SnapshotLifecycleError("DURABLE_LEDGER_INTEGRITY_INVALID")

    def _sequence(self):
        return int(self.ledger._sequence_base + len(self.ledger.journal))

    def _is_stale(self):
        if not self.snapshot_path.exists(): return True
        document = read_snapshot(self.snapshot_path)
        verify_snapshot_certificate(document, self.certificate_verifier)
        if document["ledger_id"] != self.ledger.ledger_id:
            raise SnapshotLifecycleError("LATEST_SNAPSHOT_LEDGER_MISMATCH")
        drift = self._sequence() - document["sequence"]
        if drift < 0: raise SnapshotLifecycleError("LATEST_SNAPSHOT_AHEAD_OF_LOCAL_LEDGER")
        age = max(0.0, datetime.now(timezone.utc).timestamp() - self.snapshot_path.stat().st_mtime)
        return age >= self.max_age_seconds or drift >= self.max_events_since_snapshot

    def _archive_and_rotate(self):
        if not self.snapshot_path.exists(): return
        history = self.snapshot_path.parent / (self.snapshot_path.name + ".history")
        history.mkdir(parents=True, exist_ok=True)
        old = read_snapshot(self.snapshot_path)
        # This snapshot was verified at the start of this run. The monotonic
        # anchor may advance legitimately when the replacement checkpoint commits.
        archived = history / f"snapshot-{old['sequence']:020d}-{old['snapshot_hash'].split(':',1)[1][:16]}.json"
        if not archived.exists():
            fd = os.open(archived, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                with os.fdopen(fd, "wb") as target, self.snapshot_path.open("rb") as source:
                    shutil.copyfileobj(source, target); target.flush(); os.fsync(target.fileno())
            except Exception:
                try: archived.unlink()
                except OSError: pass
                raise
            _fsync_directory(history)
        entries = sorted(history.glob("snapshot-*.json"), key=lambda p: p.name, reverse=True)
        for obsolete in entries[self.retention_count:]:
            obsolete.unlink()
        _fsync_directory(history)

    async def run_once(self, *, force=False):
        async with self._lock:
            self.status, self.run_count = "checking", self.run_count + 1
            staged = None
            try:
                self._require_healthy()
                existing_snapshot = self.snapshot_path.exists()
                stale = self._is_stale() if existing_snapshot else True
                if not force and not stale:
                    self.status = "healthy"
                    self.last_report = {"status": "fresh", "sequence": self._sequence(),
                                        "snapshot_path": str(self.snapshot_path)}
                    return dict(self.last_report)
                if self._sequence() < 1:
                    raise SnapshotLifecycleError("SNAPSHOT_REQUIRES_NONEMPTY_LEDGER")
                self.snapshot_path.parent.mkdir(parents=True, exist_ok=True)
                fd, name = tempfile.mkstemp(prefix=self.snapshot_path.name + ".", suffix=".staged",
                                            dir=str(self.snapshot_path.parent))
                os.close(fd); staged = Path(name)
                pending = self.ledger.create_snapshot(staged, {"pending": "BFT_CERTIFICATE_REQUIRED"})
                height = self.checkpoint_height_provider()
                if isinstance(height, bool) or not isinstance(height, int) or height < 0:
                    raise SnapshotLifecycleError("CHECKPOINT_HEIGHT_INVALID")
                certificate = await self._call(self.certify_snapshot, pending, height)
                if not isinstance(certificate, Mapping) or not certificate:
                    raise SnapshotLifecycleError("BFT_CHECKPOINT_CERTIFICATE_MISSING")
                report = self.ledger.create_snapshot(staged, dict(certificate))
                document = read_snapshot(staged)
                verify_snapshot_certificate(document, self.certificate_verifier)
                if document["snapshot_hash"] != report["snapshot_hash"] or document["sequence"] != self._sequence():
                    raise SnapshotLifecycleError("SNAPSHOT_CHANGED_DURING_CERTIFICATION")
                # Only a fully certified snapshot is offered to the distributor.
                await self._call(self.distributor, staged, document, report)
                self._archive_and_rotate()
                os.replace(staged, self.snapshot_path); staged = None
                _fsync_directory(self.snapshot_path.parent)
                self.status, self.last_error = "healthy", None
                self.last_success_at = datetime.now(timezone.utc).isoformat()
                self.last_report = {"status": "created_certified_distributed", **report,
                                    "checkpoint_epoch": certificate.get("epoch"),
                                    "checkpoint_height": certificate.get("height"),
                                    "snapshot_path": str(self.snapshot_path)}
                return dict(self.last_report)
            except Exception as exc:
                self.status = "degraded"
                self.last_error = f"{type(exc).__name__}: {str(exc)}"[:512]
                raise SnapshotLifecycleError(self.last_error) from exc
            finally:
                if staged is not None:
                    try: staged.unlink()
                    except OSError: pass

    async def run_forever(self):
        self.status = "running"; self._stop.clear()
        while not self._stop.is_set():
            try: await self.run_once()
            except SnapshotLifecycleError: pass
            try: await asyncio.wait_for(self._stop.wait(), timeout=self.interval_seconds)
            except asyncio.TimeoutError: continue
        self.status = "stopped"

    def stop(self): self._stop.set()
