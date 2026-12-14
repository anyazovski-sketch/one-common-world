"""Local encrypted persistence for ONE Messenger Double Ratchet sessions.

The vault is device-local. It stores only the authenticated encrypted export
produced by DoubleRatchetSession; never sync this database to relay nodes.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Mapping

from .agent_double_ratchet import DoubleRatchetSession, RatchetError


class AgentRatchetVault:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS ratchet_sessions(
                session_id TEXT PRIMARY KEY, encrypted_state_json TEXT NOT NULL,
                revision INTEGER NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")

    def save(self, session: DoubleRatchetSession, passphrase: str) -> dict:
        if not isinstance(session, DoubleRatchetSession):
            raise RatchetError("a valid Double Ratchet session is required")
        backup = session.export_encrypted_state(passphrase)
        raw = json.dumps(backup, sort_keys=True, separators=(",", ":"))
        with sqlite3.connect(self.path, timeout=30, isolation_level=None) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT revision FROM ratchet_sessions WHERE session_id=?",
                             (session.session_id,)).fetchone()
            revision = (row[0] + 1) if row else 1
            db.execute("""INSERT INTO ratchet_sessions
                (session_id,encrypted_state_json,revision,updated_at)
                VALUES(?,?,?,CURRENT_TIMESTAMP)
                ON CONFLICT(session_id) DO UPDATE SET
                encrypted_state_json=excluded.encrypted_state_json,
                revision=excluded.revision,updated_at=CURRENT_TIMESTAMP""",
                (session.session_id, raw, revision))
            db.commit()
        return {"session_id": session.session_id, "revision": revision, "persisted": True}

    def restore(self, session_id: str, passphrase: str,
                signing_key, peer_signing_key) -> DoubleRatchetSession:
        if not isinstance(session_id, str) or not session_id:
            raise RatchetError("session ID is required")
        with sqlite3.connect(self.path) as db:
            row = db.execute("SELECT encrypted_state_json FROM ratchet_sessions WHERE session_id=?",
                             (session_id,)).fetchone()
        if row is None:
            raise RatchetError("ratchet session backup is unavailable")
        try:
            backup = json.loads(row[0])
        except Exception as exc:
            raise RatchetError("ratchet session backup is damaged") from exc
        session = DoubleRatchetSession.restore_encrypted_state(
            backup, passphrase, signing_key, peer_signing_key)
        if session.session_id != session_id:
            raise RatchetError("restored session ID does not match vault entry")
        return session

    def send_and_persist(self, session: DoubleRatchetSession,
                         passphrase: str, plaintext: bytes) -> dict:
        """Advance and persist state before exposing ciphertext to the transport."""
        envelope = session.encrypt(plaintext)
        saved = self.save(session, passphrase)
        return {"envelope": envelope, "state": saved}

    def receive_and_persist(self, session: DoubleRatchetSession,
                            passphrase: str, envelope: Mapping[str, Any]) -> bytes:
        """Persist advanced state before releasing plaintext to the application."""
        plaintext = session.decrypt(envelope)
        self.save(session, passphrase)
        return plaintext
