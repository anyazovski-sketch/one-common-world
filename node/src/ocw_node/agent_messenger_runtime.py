"""Local encrypted persistence for ONE Messenger Double Ratchet sessions.

The vault is device-local. It stores only authenticated encrypted ratchet
backups and encrypted message envelopes; never sync this database to relays.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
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
            db.executescript("""
            CREATE TABLE IF NOT EXISTS ratchet_sessions(
                session_id TEXT PRIMARY KEY, encrypted_state_json TEXT NOT NULL,
                revision INTEGER NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS ratchet_outbox(
                session_id TEXT NOT NULL, message_id TEXT NOT NULL,
                envelope_json TEXT NOT NULL, envelope_hash TEXT NOT NULL,
                created_at REAL NOT NULL, acknowledged_at REAL,
                PRIMARY KEY(session_id,message_id));
            CREATE TABLE IF NOT EXISTS ratchet_received(
                session_id TEXT NOT NULL, message_id TEXT NOT NULL,
                envelope_hash TEXT NOT NULL, received_at REAL NOT NULL,
                PRIMARY KEY(session_id,message_id));
            """)

    @staticmethod
    def _backup(session: DoubleRatchetSession, passphrase: str) -> str:
        backup = session.export_encrypted_state(passphrase)
        return json.dumps(backup, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def _message_id(envelope: Mapping[str, Any]) -> str:
        session_id, sender, number = (envelope.get("session_id"),
                                      envelope.get("sender_one_id"), envelope.get("n"))
        if (not isinstance(session_id, str) or not session_id
                or not isinstance(sender, str) or not sender
                or isinstance(number, bool) or not isinstance(number, int) or number < 0):
            raise RatchetError("envelope has no stable ratchet message identity")
        return f"{session_id}:{sender}:{number}"

    @staticmethod
    def _restore_in_place(session: DoubleRatchetSession, backup_json: str,
                          passphrase: str) -> None:
        restored = DoubleRatchetSession.restore_encrypted_state(
            json.loads(backup_json), passphrase,
            session.signing_key, session.peer_signing_key)
        session.__dict__.clear()
        session.__dict__.update(restored.__dict__)

    @staticmethod
    def _write_state(db, session_id: str, raw: str) -> int:
        row = db.execute("SELECT revision FROM ratchet_sessions WHERE session_id=?",
                         (session_id,)).fetchone()
        revision = (row[0] + 1) if row else 1
        db.execute("""INSERT INTO ratchet_sessions
            (session_id,encrypted_state_json,revision,updated_at)
            VALUES(?,?,?,CURRENT_TIMESTAMP)
            ON CONFLICT(session_id) DO UPDATE SET
            encrypted_state_json=excluded.encrypted_state_json,
            revision=excluded.revision,updated_at=CURRENT_TIMESTAMP""",
            (session_id, raw, revision))
        return revision

    def save(self, session: DoubleRatchetSession, passphrase: str) -> dict:
        if not isinstance(session, DoubleRatchetSession):
            raise RatchetError("a valid Double Ratchet session is required")
        raw = self._backup(session, passphrase)
        with sqlite3.connect(self.path, timeout=30, isolation_level=None) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            revision = self._write_state(db, session.session_id, raw)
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
        """Atomically persist advanced ratchet state and ciphertext outbox before sending."""
        before = self._backup(session, passphrase)
        try:
            envelope = session.encrypt(plaintext)
            message_id = self._message_id(envelope)
            envelope_json = json.dumps(dict(envelope), sort_keys=True, separators=(",", ":"))
            envelope_hash = hashlib.sha256(envelope_json.encode("utf-8")).hexdigest()
            state_json = self._backup(session, passphrase)
            with sqlite3.connect(self.path, timeout=30, isolation_level=None) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                revision = self._write_state(db, session.session_id, state_json)
                db.execute("""INSERT INTO ratchet_outbox
                    (session_id,message_id,envelope_json,envelope_hash,created_at,acknowledged_at)
                    VALUES(?,?,?,?,?,NULL)""",
                    (session.session_id, message_id, envelope_json, envelope_hash, time.time()))
                db.commit()
            return {"envelope": envelope, "message_id": message_id,
                    "state_revision": revision, "persisted": True}
        except Exception:
            self._restore_in_place(session, before, passphrase)
            raise

    def pending_outbox(self, session_id: str, limit: int = 100) -> list[dict]:
        if not isinstance(session_id, str) or not session_id:
            raise RatchetError("session ID is required")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise RatchetError("outbox limit must be between 1 and 500")
        with sqlite3.connect(self.path) as db:
            rows = db.execute("""SELECT message_id,envelope_json,envelope_hash
                FROM ratchet_outbox WHERE session_id=? AND acknowledged_at IS NULL
                ORDER BY created_at,message_id LIMIT ?""", (session_id, limit)).fetchall()
        return [{"message_id": row[0], "envelope": json.loads(row[1]),
                 "envelope_hash": row[2]} for row in rows]

    def acknowledge_outbox(self, session_id: str, message_id: str,
                           envelope_hash: str) -> bool:
        with sqlite3.connect(self.path, timeout=30) as db:
            row = db.execute("""SELECT envelope_hash FROM ratchet_outbox
                WHERE session_id=? AND message_id=?""", (session_id, message_id)).fetchone()
            if row is None or row[0] != envelope_hash:
                raise RatchetError("outbox acknowledgement does not match stored ciphertext")
            db.execute("""UPDATE ratchet_outbox SET acknowledged_at=COALESCE(acknowledged_at,?)
                WHERE session_id=? AND message_id=?""", (time.time(), session_id, message_id))
        return True

    def receive_and_persist(self, session: DoubleRatchetSession,
                            passphrase: str, envelope: Mapping[str, Any]) -> bytes | None:
        """Persist advanced state and dedup marker atomically before releasing plaintext.

        Returns None for an already-committed message, allowing inbox recovery to
        mark it processed without decrypting the same ratchet key twice.
        """
        message_id = self._message_id(envelope)
        envelope_json = json.dumps(dict(envelope), sort_keys=True, separators=(",", ":"))
        envelope_hash = hashlib.sha256(envelope_json.encode("utf-8")).hexdigest()
        with sqlite3.connect(self.path) as db:
            prior = db.execute("""SELECT envelope_hash FROM ratchet_received
                WHERE session_id=? AND message_id=?""",
                (session.session_id, message_id)).fetchone()
        if prior is not None:
            if prior[0] != envelope_hash:
                raise RatchetError("received message ID was reused with different ciphertext")
            return None

        before = self._backup(session, passphrase)
        try:
            plaintext = session.decrypt(envelope)
            state_json = self._backup(session, passphrase)
            with sqlite3.connect(self.path, timeout=30, isolation_level=None) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                prior = db.execute("""SELECT envelope_hash FROM ratchet_received
                    WHERE session_id=? AND message_id=?""",
                    (session.session_id, message_id)).fetchone()
                if prior is not None:
                    db.rollback()
                    if prior[0] != envelope_hash:
                        raise RatchetError("received message ID was reused with different ciphertext")
                    self._restore_in_place(session, before, passphrase)
                    return None
                self._write_state(db, session.session_id, state_json)
                db.execute("""INSERT INTO ratchet_received
                    VALUES(?,?,?,?)""",
                    (session.session_id, message_id, envelope_hash, time.time()))
                db.commit()
            return plaintext
        except Exception:
            self._restore_in_place(session, before, passphrase)
            raise


async def flush_ratchet_outbox(vault: AgentRatchetVault, session_id: str,
                               recipient_one_id: str, stream_id: str,
                               delivery_node, peer_id: str, host: str, port: int,
                               limit: int = 100) -> dict:
    """Bridge the device-local encrypted Ratchet outbox into durable P2P delivery."""
    pending = vault.pending_outbox(session_id, limit)
    queued = 0
    for item in pending:
        delivery_node.enqueue_agent_message(
            recipient_one_id, stream_id, item["message_id"], item["envelope"])
        queued += 1
    delivery = await delivery_node.deliver_agent_messages_to_peer(
        peer_id, host, port, recipient_one_id, stream_id, limit)
    # Acknowledge local encrypted outbox only after durable remote inbox receipt.
    for item in pending:
        vault.acknowledge_outbox(session_id, item["message_id"], item["envelope_hash"])
    return {"queued": queued, **delivery, "vault_acknowledged": len(pending)}
