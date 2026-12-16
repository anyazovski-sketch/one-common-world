"""Content-addressed image storage with verified peer replication hooks.

Media is immutable and identified by its SHA-256 digest. The local store is a
cache/replica, not an authority: callers must require BFT freshness before
publishing references in social events.
"""
from __future__ import annotations

import hashlib
import mimetypes
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Callable


class MediaStoreError(ValueError):
    pass


_ALLOWED = {"image/jpeg", "image/png", "image/webp"}
_HASH = re.compile(r"^[0-9a-f]{64}$")


class ContentAddressedMediaStore:
    def __init__(self, root: str | Path, max_bytes: int = 524288):
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1024 <= max_bytes <= 8 * 1024 * 1024:
            raise MediaStoreError("media size limit must be between 1 KiB and 8 MiB")
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes
        self.db_path = self.root / "media-index.sqlite3"
        with sqlite3.connect(self.db_path) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS media (sha256 TEXT PRIMARY KEY, mime TEXT NOT NULL, size INTEGER NOT NULL)")
    
    def _path(self, digest: str) -> Path:
        if not isinstance(digest, str) or not _HASH.fullmatch(digest):
            raise MediaStoreError("invalid media digest")
        return self.root / digest[:2] / digest[2:4] / digest

    @staticmethod
    def _sniff(data: bytes) -> str:
        if data.startswith(b"\xff\xd8\xff"):
            return "image/jpeg"
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            return "image/png"
        if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            return "image/webp"
        raise MediaStoreError("only JPEG, PNG and WebP image bytes are accepted")

    def put(self, data: bytes, declared_mime: str | None = None) -> dict:
        if not isinstance(data, bytes) or not data or len(data) > self.max_bytes:
            raise MediaStoreError("image is empty or exceeds the configured size limit")
        mime = self._sniff(data)
        if declared_mime is not None and declared_mime != mime:
            raise MediaStoreError("declared media type does not match image bytes")
        digest = hashlib.sha256(data).hexdigest()
        target = self._path(digest)
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            fd, temp_name = tempfile.mkstemp(prefix=".upload-", dir=target.parent)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temp_name, target)
            finally:
                if os.path.exists(temp_name):
                    os.unlink(temp_name)
        with sqlite3.connect(self.db_path) as db:
            db.execute("INSERT OR IGNORE INTO media VALUES(?,?,?)", (digest, mime, len(data)))
        return {"sha256": digest, "mime": mime, "size": len(data), "uri": f"ocw-media://sha256/{digest}"}

    def get(self, digest: str) -> tuple[bytes, str] | None:
        target = self._path(digest)
        if not target.is_file():
            return None
        data = target.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise MediaStoreError("stored media failed content hash verification")
        with sqlite3.connect(self.db_path) as db:
            row = db.execute("SELECT mime,size FROM media WHERE sha256=?", (digest,)).fetchone()
        if row is None or row[1] != len(data) or self._sniff(data) != row[0]:
            raise MediaStoreError("media metadata does not match stored bytes")
        return data, row[0]

    def import_replica(self, digest: str, data: bytes, mime: str) -> dict:
        if hashlib.sha256(data).hexdigest() != digest:
            raise MediaStoreError("replica bytes do not match requested content hash")
        result = self.put(data, mime)
        if result["sha256"] != digest:
            raise MediaStoreError("replica content address mismatch")
        return result
