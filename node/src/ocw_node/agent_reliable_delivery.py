"""Durable ordered message delivery, acknowledgements and idempotent processing.

Exactly-once effects are guaranteed only for effects committed in the same SQLite
transaction as the processed-operation marker. External effects must use an
idempotency key or transactional outbox at the application boundary.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Mapping

import rfc8785


class AgentDeliveryError(ValueError):
    pass


def _canonical(value: Mapping[str, Any]) -> str:
    try:
        return rfc8785.dumps(dict(value)).decode("utf-8")
    except Exception as exc:
        raise AgentDeliveryError("message must be canonical-JSON serializable") from exc


class AgentReliableMessageStore:
    """SQLite-backed durable outbox/inbox with per-stream ordering and deduplication."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS agent_delivery_streams(
                one_id TEXT NOT NULL, stream_id TEXT NOT NULL, next_sequence INTEGER NOT NULL,
                PRIMARY KEY(one_id, stream_id));
            CREATE TABLE IF NOT EXISTS agent_delivery_outbox(
                one_id TEXT NOT NULL, stream_id TEXT NOT NULL, sequence INTEGER NOT NULL,
                idempotency_key TEXT NOT NULL, payload_json TEXT NOT NULL, payload_hash TEXT NOT NULL,
                created_at REAL NOT NULL, acknowledged_at REAL,
                PRIMARY KEY(one_id, stream_id, sequence),
                UNIQUE(one_id, stream_id, idempotency_key));
            CREATE TABLE IF NOT EXISTS agent_delivery_inbox(
                one_id TEXT NOT NULL, stream_id TEXT NOT NULL, sequence INTEGER NOT NULL,
                idempotency_key TEXT NOT NULL, payload_json TEXT NOT NULL, payload_hash TEXT NOT NULL,
                received_at REAL NOT NULL, processed_at REAL,
                PRIMARY KEY(one_id, stream_id, sequence),
                UNIQUE(one_id, stream_id, idempotency_key));
            CREATE TABLE IF NOT EXISTS agent_delivery_operations(
                one_id TEXT NOT NULL, operation_id TEXT NOT NULL, result_json TEXT NOT NULL,
                processed_at REAL NOT NULL,
                PRIMARY KEY(one_id, operation_id));
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @staticmethod
    def _validate_scope(one_id: str, stream_id: str, idempotency_key: str):
        for name, value in (("one_id", one_id), ("stream_id", stream_id),
                            ("idempotency_key", idempotency_key)):
            if not isinstance(value, str) or not value or len(value) > 256:
                raise AgentDeliveryError(f"invalid {name}")

    def enqueue(self, one_id: str, stream_id: str, idempotency_key: str,
                payload: Mapping[str, Any]) -> dict:
        self._validate_scope(one_id, stream_id, idempotency_key)
        if not isinstance(payload, Mapping):
            raise AgentDeliveryError("payload must be an object")
        raw = _canonical(payload)
        digest = hashlib.sha256(raw.encode()).hexdigest()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("""SELECT sequence,payload_hash FROM agent_delivery_outbox
                WHERE one_id=? AND stream_id=? AND idempotency_key=?""",
                (one_id, stream_id, idempotency_key)).fetchone()
            if existing:
                if existing["payload_hash"] != digest:
                    raise AgentDeliveryError("idempotency key reused with different payload")
                db.commit()
                return {"sequence": existing["sequence"], "duplicate": True, "payload_hash": digest}
            db.execute("""INSERT OR IGNORE INTO agent_delivery_streams
                (one_id,stream_id,next_sequence) VALUES(?,?,1)""", (one_id, stream_id))
            sequence = db.execute("""SELECT next_sequence FROM agent_delivery_streams
                WHERE one_id=? AND stream_id=?""", (one_id, stream_id)).fetchone()[0]
            db.execute("""UPDATE agent_delivery_streams SET next_sequence=next_sequence+1
                WHERE one_id=? AND stream_id=?""", (one_id, stream_id))
            db.execute("""INSERT INTO agent_delivery_outbox
                VALUES(?,?,?,?,?,?,?,NULL)""",
                (one_id, stream_id, sequence, idempotency_key, raw, digest, time.time()))
            db.commit()
        return {"sequence": sequence, "duplicate": False, "payload_hash": digest}

    def pending(self, one_id: str, stream_id: str, after_sequence: int = 0,
                limit: int = 100) -> list[dict]:
        self._validate_scope(one_id, stream_id, "query")
        if isinstance(after_sequence, bool) or not isinstance(after_sequence, int) or after_sequence < 0:
            raise AgentDeliveryError("after_sequence must be non-negative")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise AgentDeliveryError("limit must be between 1 and 500")
        with self._connect() as db:
            rows = db.execute("""SELECT sequence,idempotency_key,payload_json,payload_hash
                FROM agent_delivery_outbox WHERE one_id=? AND stream_id=? AND acknowledged_at IS NULL
                AND sequence>? ORDER BY sequence LIMIT ?""",
                (one_id, stream_id, after_sequence, limit)).fetchall()
        return [{"one_id": one_id, "stream_id": stream_id, "sequence": row["sequence"],
                 "idempotency_key": row["idempotency_key"], "payload": json.loads(row["payload_json"]),
                 "payload_hash": row["payload_hash"]} for row in rows]

    def acknowledge(self, one_id: str, stream_id: str, sequence: int,
                    payload_hash: str) -> bool:
        self._validate_scope(one_id, stream_id, "ack")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise AgentDeliveryError("invalid acknowledgement sequence")
        with self._connect() as db:
            row = db.execute("""SELECT payload_hash FROM agent_delivery_outbox
                WHERE one_id=? AND stream_id=? AND sequence=?""",
                (one_id, stream_id, sequence)).fetchone()
            if row is None or row["payload_hash"] != payload_hash:
                raise AgentDeliveryError("acknowledgement does not match an outbox message")
            db.execute("""UPDATE agent_delivery_outbox SET acknowledged_at=COALESCE(acknowledged_at,?)
                WHERE one_id=? AND stream_id=? AND sequence=?""",
                (time.time(), one_id, stream_id, sequence))
        return True

    def receive(self, message: Mapping[str, Any]) -> dict:
        required = {"one_id", "stream_id", "sequence", "idempotency_key", "payload", "payload_hash"}
        if not isinstance(message, Mapping) or set(message) != required:
            raise AgentDeliveryError("malformed replicated message")
        one_id, stream_id, key = message["one_id"], message["stream_id"], message["idempotency_key"]
        self._validate_scope(one_id, stream_id, key)
        sequence = message["sequence"]
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise AgentDeliveryError("invalid message sequence")
        raw = _canonical(message["payload"])
        digest = hashlib.sha256(raw.encode()).hexdigest()
        if digest != message["payload_hash"]:
            raise AgentDeliveryError("message payload hash mismatch")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("""SELECT sequence,payload_hash FROM agent_delivery_inbox
                WHERE one_id=? AND stream_id=? AND idempotency_key=?""",
                (one_id, stream_id, key)).fetchone()
            if existing:
                if existing["sequence"] != sequence or existing["payload_hash"] != digest:
                    raise AgentDeliveryError("conflicting duplicate message")
                db.commit()
                return {"accepted": True, "duplicate": True, "sequence": sequence,
                        "ack": {"sequence": sequence, "payload_hash": digest}}
            last = db.execute("""SELECT COALESCE(MAX(sequence),0) FROM agent_delivery_inbox
                WHERE one_id=? AND stream_id=?""", (one_id, stream_id)).fetchone()[0]
            if sequence != last + 1:
                raise AgentDeliveryError(f"out-of-order message: expected {last + 1}, got {sequence}")
            db.execute("""INSERT INTO agent_delivery_inbox
                VALUES(?,?,?,?,?,?,?,NULL)""",
                (one_id, stream_id, sequence, key, raw, digest, time.time()))
            db.commit()
        return {"accepted": True, "duplicate": False, "sequence": sequence,
                "ack": {"sequence": sequence, "payload_hash": digest}}

    def process_once(self, one_id: str, operation_id: str,
                     effect: Callable[[sqlite3.Connection, Mapping[str, Any]], Any]) -> dict:
        """Atomically apply local DB effects and persist the deduplication marker."""
        self._validate_scope(one_id, "operations", operation_id)
        if not callable(effect):
            raise AgentDeliveryError("effect must be callable")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("""SELECT result_json FROM agent_delivery_operations
                WHERE one_id=? AND operation_id=?""", (one_id, operation_id)).fetchone()
            if prior:
                db.commit()
                return {"duplicate": True, "result": json.loads(prior["result_json"])}
            result = effect(db, {"one_id": one_id, "operation_id": operation_id})
            try:
                result_json = _canonical(result if isinstance(result, Mapping) else {"value": result})
            except AgentDeliveryError:
                raise
            db.execute("""INSERT INTO agent_delivery_operations
                VALUES(?,?,?,?)""", (one_id, operation_id, result_json, time.time()))
            db.commit()
            return {"duplicate": False, "result": json.loads(result_json)}

    def process_message_once(self, one_id: str, stream_id: str, sequence: int,
                             effect: Callable[[sqlite3.Connection, Mapping[str, Any]], Any]) -> dict:
        """Atomically process an inbox message, persist its result and mark it processed."""
        self._validate_scope(one_id, stream_id, "process")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise AgentDeliveryError("invalid message sequence")
        if not callable(effect):
            raise AgentDeliveryError("effect must be callable")
        operation_id = f"{stream_id}:{sequence}"
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("""SELECT result_json FROM agent_delivery_operations
                WHERE one_id=? AND operation_id=?""", (one_id, operation_id)).fetchone()
            if prior:
                db.commit()
                return {"duplicate": True, "result": json.loads(prior["result_json"])}
            message = db.execute("""SELECT payload_json,idempotency_key FROM agent_delivery_inbox
                WHERE one_id=? AND stream_id=? AND sequence=?""",
                (one_id, stream_id, sequence)).fetchone()
            if message is None:
                raise AgentDeliveryError("message is not present in the durable inbox")
            result = effect(db, {"one_id": one_id, "stream_id": stream_id,
                                 "sequence": sequence, "operation_id": operation_id,
                                 "idempotency_key": message["idempotency_key"],
                                 "payload": json.loads(message["payload_json"])})
            result_json = _canonical(result if isinstance(result, Mapping) else {"value": result})
            db.execute("""INSERT INTO agent_delivery_operations
                VALUES(?,?,?,?)""", (one_id, operation_id, result_json, time.time()))
            db.execute("""UPDATE agent_delivery_inbox SET processed_at=?
                WHERE one_id=? AND stream_id=? AND sequence=?""",
                (time.time(), one_id, stream_id, sequence))
            db.commit()
            return {"duplicate": False, "result": json.loads(result_json)}

    def inbox(self, one_id: str, stream_id: str, after_sequence: int = 0,
              limit: int = 100) -> list[dict]:
        self._validate_scope(one_id, stream_id, "query")
        with self._connect() as db:
            rows = db.execute("""SELECT sequence,idempotency_key,payload_json,payload_hash,processed_at
                FROM agent_delivery_inbox WHERE one_id=? AND stream_id=? AND sequence>?
                ORDER BY sequence LIMIT ?""", (one_id, stream_id, after_sequence, limit)).fetchall()
        return [{"sequence": row["sequence"], "idempotency_key": row["idempotency_key"],
                 "payload": json.loads(row["payload_json"]), "payload_hash": row["payload_hash"],
                 "processed": row["processed_at"] is not None} for row in rows]

    def pending_inbox(self, one_id: str, stream_id: str, after_sequence: int = 0,
                      limit: int = 100) -> list[dict]:
        """Return only unprocessed durable inbox messages for browser synchronization."""
        self._validate_scope(one_id, stream_id, "query")
        if isinstance(after_sequence, bool) or not isinstance(after_sequence, int) or after_sequence < 0:
            raise AgentDeliveryError("after_sequence must be non-negative")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise AgentDeliveryError("limit must be between 1 and 100")
        with self._connect() as db:
            rows = db.execute("""SELECT sequence,idempotency_key,payload_json,payload_hash
                FROM agent_delivery_inbox WHERE one_id=? AND stream_id=? AND sequence>?
                AND processed_at IS NULL ORDER BY sequence LIMIT ?""",
                (one_id, stream_id, after_sequence, limit)).fetchall()
        return [{"sequence": row["sequence"], "idempotency_key": row["idempotency_key"],
                 "payload": json.loads(row["payload_json"]), "payload_hash": row["payload_hash"],
                 "processed": False} for row in rows]

    def pending_streams(self, one_id: str) -> list[dict]:
        """List private-delivery streams with unprocessed inbox entries for one recipient."""
        if not isinstance(one_id, str) or not one_id or len(one_id) > 256:
            raise AgentDeliveryError("invalid recipient ONE ID")
        with self._connect() as db:
            rows = db.execute("""SELECT stream_id,COUNT(*) AS pending_count,
                MIN(sequence) AS first_sequence
                FROM agent_delivery_inbox WHERE one_id=? AND processed_at IS NULL
                GROUP BY stream_id ORDER BY MIN(received_at),stream_id""",
                (one_id,)).fetchall()
        return [{"stream_id": row["stream_id"], "pending_count": row["pending_count"],
                 "first_sequence": row["first_sequence"]} for row in rows]

    def promote_replica_to_outbox(self, one_id: str, stream_id: str) -> dict:
        """Promote a replicated inbox stream to an active sender outbox after failover.

        Sequence numbers, idempotency keys and payload hashes are preserved. The
        receiving peer may see a replay if the former primary delivered just before
        failing; its durable inbox deduplicates that replay.
        """
        self._validate_scope(one_id, stream_id, "promotion")
        promoted = 0
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("""SELECT sequence,idempotency_key,payload_json,payload_hash,received_at
                FROM agent_delivery_inbox WHERE one_id=? AND stream_id=? ORDER BY sequence""",
                (one_id, stream_id)).fetchall()
            for row in rows:
                by_sequence = db.execute("""SELECT idempotency_key,payload_hash FROM agent_delivery_outbox
                    WHERE one_id=? AND stream_id=? AND sequence=?""",
                    (one_id, stream_id, row["sequence"])).fetchone()
                by_key = db.execute("""SELECT sequence,payload_hash FROM agent_delivery_outbox
                    WHERE one_id=? AND stream_id=? AND idempotency_key=?""",
                    (one_id, stream_id, row["idempotency_key"])).fetchone()
                if by_sequence is not None or by_key is not None:
                    if (by_sequence is None or by_key is None
                            or by_sequence["idempotency_key"] != row["idempotency_key"]
                            or by_key["sequence"] != row["sequence"]
                            or by_sequence["payload_hash"] != row["payload_hash"]
                            or by_key["payload_hash"] != row["payload_hash"]):
                        db.rollback()
                        raise AgentDeliveryError("replica promotion conflicts with existing outbox state")
                    continue
                db.execute("""INSERT INTO agent_delivery_outbox
                    VALUES(?,?,?,?,?,?,?,NULL)""",
                    (one_id, stream_id, row["sequence"], row["idempotency_key"],
                     row["payload_json"], row["payload_hash"], row["received_at"]))
                promoted += 1
            next_sequence = db.execute("""SELECT COALESCE(MAX(sequence),0)+1
                FROM agent_delivery_outbox WHERE one_id=? AND stream_id=?""",
                (one_id, stream_id)).fetchone()[0]
            db.execute("""INSERT INTO agent_delivery_streams(one_id,stream_id,next_sequence)
                VALUES(?,?,?) ON CONFLICT(one_id,stream_id) DO UPDATE SET
                next_sequence=MAX(agent_delivery_streams.next_sequence,excluded.next_sequence)""",
                (one_id, stream_id, next_sequence))
            db.commit()
        return {"promoted": promoted, "next_sequence": next_sequence}

    def export_after(self, one_id: str, stream_id: str, after_sequence: int = 0,
                     limit: int = 100) -> list[dict]:
        self._validate_scope(one_id, stream_id, "query")
        if isinstance(after_sequence, bool) or not isinstance(after_sequence, int) or after_sequence < 0:
            raise AgentDeliveryError("after_sequence must be non-negative")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise AgentDeliveryError("limit must be between 1 and 100")
        with self._connect() as db:
            rows = db.execute("""SELECT sequence,idempotency_key,payload_json,payload_hash
                FROM agent_delivery_outbox WHERE one_id=? AND stream_id=? AND sequence>?
                UNION
                SELECT sequence,idempotency_key,payload_json,payload_hash
                FROM agent_delivery_inbox WHERE one_id=? AND stream_id=? AND sequence>?
                ORDER BY sequence LIMIT ?""",
                (one_id, stream_id, after_sequence, one_id, stream_id, after_sequence, limit)).fetchall()
        return [{"one_id": one_id, "stream_id": stream_id, "sequence": row["sequence"],
                 "idempotency_key": row["idempotency_key"], "payload": json.loads(row["payload_json"]),
                 "payload_hash": row["payload_hash"]} for row in rows]

    def import_batch(self, messages: list[Mapping[str, Any]]) -> dict:
        if not isinstance(messages, list) or len(messages) > 100:
            raise AgentDeliveryError("replication batch must contain at most 100 messages")
        accepted = []
        for message in messages:
            accepted.append(self.receive(message))
        return {"accepted": len(accepted), "last_sequence": accepted[-1]["sequence"] if accepted else None}
