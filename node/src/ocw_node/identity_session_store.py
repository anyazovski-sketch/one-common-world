"""Durable local session and signed-request replay storage.

This SQLite implementation survives process restarts on one node. It is not a
consensus-replicated store; multi-node deployments must provide a shared,
linearizable backend before treating sessions or replay protection as distributed.
"""
from __future__ import annotations

import hashlib
import re
import sqlite3
import threading
from pathlib import Path


class IdentitySessionStoreError(RuntimeError):
    """The durable identity session store is unavailable or inconsistent."""


class SQLiteIdentitySessionStore:
    """Store only token hashes and replay markers in a transactional SQLite DB."""

    def __init__(self, database_path: str):
        if not isinstance(database_path, str) or not database_path.strip():
            raise ValueError("database_path must be a non-empty path")
        if database_path != ":memory:":
            Path(database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self.database_path = database_path
        self._lock = threading.RLock()
        try:
            self._db = sqlite3.connect(
                database_path, timeout=10, check_same_thread=False,
                isolation_level=None,
            )
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA busy_timeout=10000")
            if database_path != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
                self._db.execute("PRAGMA synchronous=FULL")
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS identity_sessions (
                    token_hash TEXT PRIMARY KEY,
                    one_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
                );
                CREATE INDEX IF NOT EXISTS identity_sessions_expiry
                    ON identity_sessions(expires_at);
                CREATE TABLE IF NOT EXISTS identity_request_nonces (
                    one_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    PRIMARY KEY (one_id, nonce)
                );
                CREATE INDEX IF NOT EXISTS identity_request_nonces_expiry
                    ON identity_request_nonces(expires_at);
            """)
        except (OSError, sqlite3.Error) as exc:
            raise IdentitySessionStoreError("cannot initialize durable identity store") from exc

    @staticmethod
    def _validate_hash(token_hash: str) -> None:
        if not isinstance(token_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", token_hash):
            raise ValueError("token_hash must be a SHA-256 hex digest")

    def create_session(self, token_hash: str, one_id: str, expires_at: int,
                       controller_public_key: str | None = None,
                       challenge=None, controller_signature: str | None = None) -> None:
        self._validate_hash(token_hash)
        if not isinstance(one_id, str) or not one_id.startswith("one:"):
            raise ValueError("invalid ONE ID")
        if isinstance(expires_at, bool) or not isinstance(expires_at, int):
            raise ValueError("expires_at must be an integer")
        try:
            with self._lock:
                self._db.execute(
                    "INSERT INTO identity_sessions(token_hash, one_id, expires_at, revoked) VALUES (?, ?, ?, 0)",
                    (token_hash, one_id, expires_at),
                )
        except sqlite3.Error as exc:
            raise IdentitySessionStoreError("cannot persist identity session") from exc

    def get_session(self, token_hash: str, now: int) -> str | None:
        self._validate_hash(token_hash)
        try:
            with self._lock:
                row = self._db.execute(
                    "SELECT one_id FROM identity_sessions "
                    "WHERE token_hash=? AND expires_at>? AND revoked=0",
                    (token_hash, now),
                ).fetchone()
            return row["one_id"] if row else None
        except sqlite3.Error as exc:
            raise IdentitySessionStoreError("cannot read identity session") from exc

    def revoke_session(self, token_hash: str) -> bool:
        self._validate_hash(token_hash)
        try:
            with self._lock:
                cursor = self._db.execute(
                    "UPDATE identity_sessions SET revoked=1 WHERE token_hash=? AND revoked=0",
                    (token_hash,),
                )
            return cursor.rowcount == 1
        except sqlite3.Error as exc:
            raise IdentitySessionStoreError("cannot revoke identity session") from exc

    def consume_nonce(self, one_id: str, nonce: str, expires_at: int, now: int,
                      request_envelope=None, signature: str | None = None) -> bool:
        if not isinstance(one_id, str) or not one_id.startswith("one:"):
            raise ValueError("invalid ONE ID")
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128:
            raise ValueError("invalid request nonce")
        try:
            with self._lock:
                self._db.execute("BEGIN IMMEDIATE")
                try:
                    self._db.execute(
                        "DELETE FROM identity_request_nonces WHERE expires_at<=?", (now,))
                    self._db.execute(
                        "INSERT INTO identity_request_nonces(one_id, nonce, expires_at) VALUES (?, ?, ?)",
                        (one_id, nonce, expires_at),
                    )
                    self._db.execute("COMMIT")
                    return True
                except sqlite3.IntegrityError:
                    self._db.execute("ROLLBACK")
                    return False
                except Exception:
                    self._db.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise IdentitySessionStoreError("cannot persist signed-request replay marker") from exc

    def purge_expired(self, now: int) -> None:
        try:
            with self._lock:
                self._db.execute("BEGIN IMMEDIATE")
                self._db.execute("DELETE FROM identity_sessions WHERE expires_at<=?", (now,))
                self._db.execute("DELETE FROM identity_request_nonces WHERE expires_at<=?", (now,))
                self._db.execute("COMMIT")
        except sqlite3.Error as exc:
            try:
                self._db.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise IdentitySessionStoreError("cannot purge expired identity state") from exc

    def close(self) -> None:
        with self._lock:
            self._db.close()
