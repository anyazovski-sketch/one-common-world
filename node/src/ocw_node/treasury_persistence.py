"""Durable append-only JSONL storage for the OCW Treasury Ledger reference core."""
from __future__ import annotations

import json
import os
from pathlib import Path
import threading
from typing import Any

import rfc8785


class PersistenceError(RuntimeError):
    """The durable journal cannot safely be read or written."""


class TreasuryJournalStore:
    """Fsync-backed append-only event journal; malformed tails fail closed."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)
        self._lock = threading.RLock()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists() and not self.path.is_file():
                raise PersistenceError("JOURNAL_PATH_NOT_REGULAR_FILE")
            if not self.path.exists():
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
                self._fsync_directory()
        except PersistenceError:
            raise
        except OSError as exc:
            raise PersistenceError("JOURNAL_OPEN_FAILED") from exc

    def _fsync_directory(self) -> None:
        flags = getattr(os, "O_DIRECTORY", 0) | os.O_RDONLY
        fd = os.open(self.path.parent, flags)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def append(self, record: dict[str, Any]) -> None:
        try:
            encoded = rfc8785.dumps(record) + b"\n"
            with self._lock:
                fd = os.open(self.path, os.O_APPEND | os.O_WRONLY)
                try:
                    view = memoryview(encoded)
                    while view:
                        written = os.write(fd, view)
                        if written <= 0:
                            raise OSError("short journal write")
                        view = view[written:]
                    os.fsync(fd)
                finally:
                    os.close(fd)
        except Exception as exc:
            if isinstance(exc, PersistenceError):
                raise
            raise PersistenceError("JOURNAL_WRITE_FAILED") from exc

    def read_all(self) -> list[dict[str, Any]]:
        try:
            with self._lock:
                raw = self.path.read_bytes()
        except OSError as exc:
            raise PersistenceError("JOURNAL_READ_FAILED") from exc
        if not raw:
            return []
        if not raw.endswith(b"\n"):
            raise PersistenceError("JOURNAL_TRUNCATED")
        records = []
        for line_number, line in enumerate(raw.splitlines(), start=1):
            if not line:
                raise PersistenceError("JOURNAL_EMPTY_RECORD")
            try:
                item = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise PersistenceError(f"JOURNAL_CORRUPT_LINE_{line_number}") from exc
            if not isinstance(item, dict):
                raise PersistenceError(f"JOURNAL_INVALID_RECORD_{line_number}")
            records.append(item)
        return records
