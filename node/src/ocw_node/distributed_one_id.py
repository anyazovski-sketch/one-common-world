"""Reference components for ONE ID guardian approval and replay-safe registry state.

SQLiteRegistry is a durable single-process reference adapter, NOT distributed consensus.
Production deployments must replicate its state through a separately specified consensus layer.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature

from .one_id import (
    OneIDError,
    _document_hash,
    _public_key_text,
    _b64d,
    _b64e,
    RECOVERY_DOMAIN,
    _recovery_statement,
    verify_one_id,
    verify_one_id_transition,
)

MAX_CLOCK_SKEW_SECONDS = 120
MAX_REQUEST_LIFETIME_SECONDS = 3600
REQUEST_DOMAIN = b"OCW-ONE-ID-RECOVERY-REQUEST-V1\n"


class DistributedOneIDError(ValueError):
    """Invalid guardian or registry operation."""


def _parse_utc(value: str) -> datetime:
    if not isinstance(value, str):
        raise DistributedOneIDError("timestamp must be a string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise DistributedOneIDError("invalid RFC3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise DistributedOneIDError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def sign_recovery_request(request: Mapping[str, Any], new_controller_private_key) -> dict[str, Any]:
    """Attach proof-of-possession signature from the proposed replacement key."""
    from .one_id import _b64e
    unsigned = dict(request)
    unsigned.pop("requester_signature", None)
    if unsigned.get("new_controller_public_key") != _public_key_text(new_controller_private_key.public_key()):
        raise DistributedOneIDError("private key does not match the proposed controller public key")
    result = dict(unsigned)
    result["requester_signature"] = {
        "algorithm": "Ed25519",
        "encoding": "base64url-nopad",
        "value": _b64e(new_controller_private_key.sign(REQUEST_DOMAIN + rfc8785.dumps(unsigned))),
    }
    return result


def validate_recovery_request(request: Mapping[str, Any], now: datetime | None = None) -> None:
    required = {
        "protocol", "protocol_version", "request_id", "one_id",
        "previous_revision", "previous_document_hash",
        "new_controller_public_key", "issued_at", "expires_at", "requester_signature",
    }
    if not required.issubset(request):
        raise DistributedOneIDError("recovery request is missing required fields")
    if request["protocol"] != "ocw" or request["protocol_version"] != "0.1.0":
        raise DistributedOneIDError("unsupported recovery request protocol")
    request_id = request["request_id"]
    if not isinstance(request_id, str) or len(request_id) < 22 or len(request_id) > 128:
        raise DistributedOneIDError("request_id must contain at least 128 bits of entropy")
    if not request_id.isascii() or not all(c.isalnum() or c in "-_" for c in request_id):
        raise DistributedOneIDError("request_id must be unpadded base64url")
    issued = _parse_utc(request["issued_at"])
    expires = _parse_utc(request["expires_at"])
    current = now or datetime.now(timezone.utc)
    if (expires - issued).total_seconds() != MAX_REQUEST_LIFETIME_SECONDS:
        raise DistributedOneIDError("recovery request must use the fixed one-hour validity interval")
    signature_record = request["requester_signature"]
    if not isinstance(signature_record, Mapping) or signature_record.get("algorithm") != "Ed25519" or signature_record.get("encoding") != "base64url-nopad":
        raise DistributedOneIDError("invalid requester signature format")
    unsigned = dict(request)
    unsigned.pop("requester_signature", None)
    try:
        _load_public_key(request["new_controller_public_key"]).verify(
            _b64d(signature_record.get("value", ""), 64), REQUEST_DOMAIN + rfc8785.dumps(unsigned)
        )
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise DistributedOneIDError("requester signature is invalid or does not prove possession of the new key") from exc
    if issued.timestamp() > current.timestamp() + MAX_CLOCK_SKEW_SECONDS:
        raise DistributedOneIDError("recovery request is issued in the future")
    if expires.timestamp() < current.timestamp():
        raise DistributedOneIDError("recovery request has expired")


class GuardianNode:
    """Minimal guardian signer; the caller retains custody of its private key."""

    def __init__(self, guardian_id: str, private_key, decision_db: str | Path = ":memory:"):
        if not guardian_id:
            raise DistributedOneIDError("guardian_id is required")
        self.guardian_id = guardian_id
        self._private_key = private_key
        self._decision_db = str(decision_db)
        self._decision_db_connection = sqlite3.connect(self._decision_db, timeout=30, isolation_level=None, check_same_thread=False)
        with self._decision_db_connection as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS guardian_decisions (
                    request_id TEXT PRIMARY KEY,
                    statement_hash TEXT NOT NULL,
                    approval_json TEXT NOT NULL
                )
            """)

    def approve(self, previous_document: Mapping[str, Any], request: Mapping[str, Any],
                now: datetime | None = None) -> dict[str, str]:
        validate_recovery_request(request, now=now)
        if not verify_one_id(previous_document):
            raise DistributedOneIDError("previous identity document is invalid")
        if request["one_id"] != previous_document["one_id"]:
            raise DistributedOneIDError("request targets a different ONE ID")
        if request["previous_revision"] != previous_document["revision"]:
            raise DistributedOneIDError("request references a stale revision")
        if request["previous_document_hash"] != _document_hash(previous_document):
            raise DistributedOneIDError("request references a different previous document")
        allowed = {
            item["guardian_id"]: item["public_key"]
            for item in previous_document["recovery"]["guardians"]
        }
        if self.guardian_id not in allowed:
            raise DistributedOneIDError("this guardian is not in the pinned recovery policy")
        if allowed[self.guardian_id] != _public_key_text(self._private_key.public_key()):
            raise DistributedOneIDError("guardian private key does not match pinned key")
        # ONE ID Core's nonce is the recovery request id. Its signature is consequently
        # bound to the identity, prior revision/hash, target key and issue timestamp.
        statement = _recovery_statement(
            previous_document,
            request["new_controller_public_key"],
            request["request_id"],
            request["issued_at"],
        )
        statement_bytes = rfc8785.dumps(statement)
        statement_hash = hashlib.sha256(statement_bytes).hexdigest()
        with self._decision_db_connection as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT statement_hash, approval_json FROM guardian_decisions WHERE request_id=?",
                (request["request_id"],),
            ).fetchone()
            if existing:
                if existing[0] != statement_hash:
                    raise DistributedOneIDError("guardian has already decided a conflicting request with this request_id")
                return json.loads(existing[1])
            signature = self._private_key.sign(RECOVERY_DOMAIN + statement_bytes)
            approval = {"guardian_id": self.guardian_id, "signature": _b64e(signature)}
            db.execute(
                "INSERT INTO guardian_decisions(request_id, statement_hash, approval_json) VALUES(?,?,?)",
                (request["request_id"], statement_hash, json.dumps(approval, sort_keys=True)),
            )
            db.commit()
            return approval


def _load_public_key(value: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    import base64
    raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    if len(raw) != 32:
        raise DistributedOneIDError("invalid replacement controller public key")
    return Ed25519PublicKey.from_public_bytes(raw)


class SQLiteRegistry:
    """Atomic local registry with durable request-id replay protection.

    Use a shared durable database only within one trusted process boundary. Do not
    expose this adapter as a globally consistent distributed registry.
    """

    def __init__(self, database: str | Path):
        self.database = str(database)
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS identities (
                    one_id TEXT PRIMARY KEY,
                    revision INTEGER NOT NULL,
                    document_hash TEXT NOT NULL,
                    document_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active'
                );
                CREATE TABLE IF NOT EXISTS transitions (
                    one_id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    document_hash TEXT NOT NULL,
                    document_json TEXT NOT NULL,
                    request_id TEXT,
                    PRIMARY KEY (one_id, revision),
                    UNIQUE (request_id)
                );
                CREATE TABLE IF NOT EXISTS consumed_requests (
                    request_id TEXT PRIMARY KEY,
                    one_id TEXT NOT NULL,
                    statement_hash TEXT NOT NULL,
                    consumed_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS consensus_applied (
                    epoch INTEGER NOT NULL,
                    height INTEGER NOT NULL,
                    value_hash TEXT NOT NULL,
                    applied_at TEXT NOT NULL,
                    PRIMARY KEY(epoch, height)
                );
                CREATE TABLE IF NOT EXISTS identity_sessions (
                    token_hash TEXT PRIMARY KEY, one_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
                    created_epoch INTEGER NOT NULL, created_height INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS identity_session_nonces (
                    one_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at INTEGER NOT NULL,
                    created_epoch INTEGER NOT NULL, created_height INTEGER NOT NULL,
                    PRIMARY KEY (one_id, nonce)
                );
                CREATE TABLE IF NOT EXISTS identity_session_commands (
                    command_id TEXT PRIMARY KEY, command_hash TEXT NOT NULL,
                    epoch INTEGER NOT NULL, height INTEGER NOT NULL,
                    result TEXT NOT NULL DEFAULT 'applied'
                );
            """)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA journal_mode = WAL")
        return db

    def record_consensus_application(self, epoch: int, height: int,
                                     value_hash: str,
                                     now: datetime | None = None) -> bool:
        """Record any BFT-finalized application command in the checkpoint prefix."""
        if (isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0
                or isinstance(height, bool) or not isinstance(height, int) or height < 0):
            raise DistributedOneIDError("invalid consensus epoch or height")
        if (not isinstance(value_hash, str) or len(value_hash) != 64
                or any(ch not in "0123456789abcdef" for ch in value_hash)):
            raise DistributedOneIDError("invalid consensus command hash")
        timestamp = (now or datetime.now(timezone.utc)).isoformat()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT value_hash FROM consensus_applied WHERE epoch=? AND height=?",
                (epoch, height)).fetchone()
            if prior is not None:
                if prior["value_hash"] != value_hash:
                    db.rollback()
                    raise DistributedOneIDError("conflicting consensus application at occupied height")
                db.commit()
                return False
            db.execute(
                "INSERT INTO consensus_applied(epoch,height,value_hash,applied_at) VALUES(?,?,?,?)",
                (epoch, height, value_hash, timestamp))
            db.commit()
            return True

    def has_consensus_application(self, epoch: int, height: int, value_hash: str) -> bool:
        with self._connect() as db:
            row = db.execute(
                "SELECT value_hash FROM consensus_applied WHERE epoch=? AND height=?",
                (epoch, height)).fetchone()
        return row is not None and row["value_hash"] == value_hash

    def validate_consensus_command(self, epoch: int, height: int,
                                   command: Mapping[str, Any], value_hash: str,
                                   now: datetime | None = None) -> None:
        """Validate an identity command against this replica before BFT voting.

        This is deliberately read-only. Finalized commands are checked again by
        apply_consensus_command(), which performs the durable atomic mutation.
        """
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise DistributedOneIDError("invalid consensus epoch")
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise DistributedOneIDError("invalid consensus height")
        if not isinstance(command, Mapping):
            raise DistributedOneIDError("consensus command must be an object")
        calculated_hash = hashlib.sha256(rfc8785.dumps(dict(command))).hexdigest()
        if calculated_hash != value_hash:
            raise DistributedOneIDError("consensus command hash mismatch")
        operation = command.get("operation")
        document = command.get("document")
        if operation not in {"identity.genesis", "identity.transition"} or not isinstance(document, Mapping):
            raise DistributedOneIDError("unsupported consensus command")
        request_id = command.get("request_id")
        if operation == "identity.genesis":
            if set(command) != {"operation", "document"}:
                raise DistributedOneIDError("genesis command has unexpected fields")
            if document.get("revision") != 1 or not verify_one_id(document):
                raise DistributedOneIDError("only a valid revision-1 identity can be committed as genesis")
            if self.get_current(document["one_id"]) is not None:
                raise DistributedOneIDError("ONE ID is already registered; genesis cannot overwrite it")
            return
        if set(command) - {"operation", "document", "request_id"}:
            raise DistributedOneIDError("transition command has unexpected fields")
        one_id = document.get("one_id")
        if not isinstance(one_id, str):
            raise DistributedOneIDError("transition command document has no ONE ID")
        previous = self.get_current(one_id)
        if previous is None:
            raise DistributedOneIDError("ONE ID is not registered")
        if document.get("revision") != previous["revision"] + 1:
            raise DistributedOneIDError("candidate is stale or skips a revision")
        if not verify_one_id_transition(previous, document):
            raise DistributedOneIDError("candidate transition proof is invalid")
        transition = document.get("transition", {})
        if transition.get("type") == "threshold_recovery":
            issued = _parse_utc(transition.get("issued_at"))
            current_time = now or datetime.now(timezone.utc)
            if issued.timestamp() > current_time.timestamp() + MAX_CLOCK_SKEW_SECONDS:
                raise DistributedOneIDError("recovery approvals are issued in the future")
            if current_time.timestamp() > issued.timestamp() + MAX_REQUEST_LIFETIME_SECONDS:
                raise DistributedOneIDError("recovery approvals have expired")
            if (not isinstance(request_id, str) or not 22 <= len(request_id) <= 128
                    or not request_id.isascii()
                    or not all(ch.isalnum() or ch in "-_" for ch in request_id)):
                raise DistributedOneIDError("invalid recovery request_id")
            if transition.get("nonce") != request_id:
                raise DistributedOneIDError("recovery request_id does not match signed transition nonce")
            with self._connect() as db:
                if db.execute("SELECT 1 FROM consumed_requests WHERE request_id=?", (request_id,)).fetchone():
                    raise DistributedOneIDError("recovery request_id has already been consumed")
        elif request_id is not None:
            raise DistributedOneIDError("request_id is only valid for threshold recovery")

    def apply_consensus_command(self, epoch: int, height: int,
                                command: Mapping[str, Any], value_hash: str,
                                now: datetime | None = None,
                                historical_replay: bool = False) -> bool:
        """Atomically apply one finalized BFT command; exact replays are idempotent.

        Returns True when applied now and False when the same epoch/height/hash
        was already applied. A conflicting command at an occupied slot is rejected.
        """
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise DistributedOneIDError("invalid consensus epoch")
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise DistributedOneIDError("invalid consensus height")
        if not isinstance(command, Mapping):
            raise DistributedOneIDError("consensus command must be an object")
        calculated_hash = hashlib.sha256(rfc8785.dumps(dict(command))).hexdigest()
        if calculated_hash != value_hash:
            raise DistributedOneIDError("consensus command hash mismatch")
        operation = command.get("operation")
        document = command.get("document")
        if operation not in {"identity.genesis", "identity.transition"} or not isinstance(document, Mapping):
            raise DistributedOneIDError("unsupported consensus command")
        request_id = command.get("request_id")
        if operation == "identity.genesis" and set(command) != {"operation", "document"}:
            raise DistributedOneIDError("genesis command has unexpected fields")
        if operation == "identity.transition" and set(command) - {"operation", "document", "request_id"}:
            raise DistributedOneIDError("transition command has unexpected fields")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            applied = db.execute(
                "SELECT value_hash FROM consensus_applied WHERE epoch=? AND height=?",
                (epoch, height),
            ).fetchone()
            if applied:
                if applied["value_hash"] != value_hash:
                    raise DistributedOneIDError("conflicting command already occupies this consensus height")
                db.commit()
                return False

            if operation == "identity.genesis":
                if not verify_one_id(document) or document.get("revision") != 1:
                    raise DistributedOneIDError("only a valid revision-1 identity can be committed as genesis")
                one_id = document["one_id"]
                if db.execute("SELECT 1 FROM identities WHERE one_id=?", (one_id,)).fetchone():
                    raise DistributedOneIDError("ONE ID is already registered; genesis cannot overwrite it")
                digest = _document_hash(document)
                encoded = json.dumps(document, sort_keys=True, separators=(",", ":"))
                db.execute(
                    "INSERT INTO identities(one_id,revision,document_hash,document_json) VALUES(?,?,?,?)",
                    (one_id, 1, digest, encoded),
                )
                db.execute(
                    "INSERT INTO transitions(one_id,revision,document_hash,document_json) VALUES(?,?,?,?)",
                    (one_id, 1, digest, encoded),
                )
            else:
                one_id = document.get("one_id")
                if not isinstance(one_id, str):
                    raise DistributedOneIDError("transition command document has no ONE ID")
                row = db.execute(
                    "SELECT revision,document_hash,document_json FROM identities WHERE one_id=?",
                    (one_id,),
                ).fetchone()
                if not row:
                    raise DistributedOneIDError("ONE ID is not registered")
                previous = json.loads(row["document_json"])
                if document.get("revision") != row["revision"] + 1:
                    raise DistributedOneIDError("candidate is stale or skips a revision")
                if not verify_one_id_transition(previous, document):
                    raise DistributedOneIDError("candidate transition proof is invalid")
                transition = document.get("transition", {})
                if transition.get("type") == "threshold_recovery":
                    issued = _parse_utc(transition.get("issued_at"))
                    current_time = now or datetime.now(timezone.utc)
                    # Freshness is enforced when the request is submitted for consensus.
                    # Historical replay must remain deterministic and cannot expire later.
                    if not historical_replay:
                        if issued.timestamp() > current_time.timestamp() + MAX_CLOCK_SKEW_SECONDS:
                            raise DistributedOneIDError("recovery approvals are issued in the future")
                        if current_time.timestamp() > issued.timestamp() + MAX_REQUEST_LIFETIME_SECONDS:
                            raise DistributedOneIDError("recovery approvals have expired")
                    if not isinstance(request_id, str) or not 22 <= len(request_id) <= 128 or not request_id.isascii() or not all(ch.isalnum() or ch in "-_" for ch in request_id):
                        raise DistributedOneIDError("invalid recovery request_id")
                    if transition.get("nonce") != request_id:
                        raise DistributedOneIDError("recovery request_id does not match signed transition nonce")
                    if db.execute("SELECT 1 FROM consumed_requests WHERE request_id=?", (request_id,)).fetchone():
                        raise DistributedOneIDError("recovery request_id has already been consumed")
                    statement_hash = _document_hash({
                        "one_id": one_id,
                        "previous_revision": previous["revision"],
                        "previous_document_hash": row["document_hash"],
                        "new_revision": document["revision"],
                        "new_controller_public_key": document["controller"]["public_key"],
                        "request_id": request_id,
                    })
                    db.execute(
                        "INSERT INTO consumed_requests(request_id,one_id,statement_hash,consumed_at) VALUES(?,?,?,?)",
                        (request_id, one_id, statement_hash, (now or datetime.now(timezone.utc)).isoformat()),
                    )
                elif request_id is not None:
                    raise DistributedOneIDError("request_id is only valid for threshold recovery")
                digest = _document_hash(document)
                encoded = json.dumps(document, sort_keys=True, separators=(",", ":"))
                db.execute(
                    "INSERT INTO transitions(one_id,revision,document_hash,document_json,request_id) VALUES(?,?,?,?,?)",
                    (one_id, document["revision"], digest, encoded, request_id),
                )
                db.execute(
                    "UPDATE identities SET revision=?,document_hash=?,document_json=? WHERE one_id=?",
                    (document["revision"], digest, encoded, one_id),
                )
                # A controller-key rotation invalidates every prior bearer session.
                # Profile/guardian-only revisions do not interrupt active logins.
                if previous.get("controller", {}).get("public_key") != document.get(
                        "controller", {}).get("public_key"):
                    db.execute(
                        "UPDATE identity_sessions SET revoked=1 WHERE one_id=? AND revoked=0",
                        (one_id,),
                    )
            db.execute(
                "INSERT INTO consensus_applied(epoch,height,value_hash,applied_at) VALUES(?,?,?,?)",
                (epoch, height, value_hash, (now or datetime.now(timezone.utc)).isoformat()),
            )
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def register_genesis(self, document: Mapping[str, Any]) -> None:
        if not verify_one_id(document) or document["revision"] != 1:
            raise DistributedOneIDError("only a valid revision-1 document can be registered")
        one_id = document["one_id"]
        digest = _document_hash(document)
        encoded = json.dumps(document, sort_keys=True, separators=(",", ":"))
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT document_hash FROM identities WHERE one_id=?", (one_id,)).fetchone()
            if existing:
                raise DistributedOneIDError("ONE ID is already registered; genesis cannot be overwritten")
            db.execute("INSERT INTO identities(one_id, revision, document_hash, document_json) VALUES(?,?,?,?)",
                       (one_id, 1, digest, encoded))
            db.execute("INSERT INTO transitions(one_id, revision, document_hash, document_json) VALUES(?,?,?,?)",
                       (one_id, 1, digest, encoded))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def get_current(self, one_id: str) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute("SELECT document_json FROM identities WHERE one_id=?", (one_id,)).fetchone()
            return json.loads(row["document_json"]) if row else None

    def commit_transition(self, candidate: Mapping[str, Any], request_id: str | None = None,
                          now: datetime | None = None) -> None:
        one_id = candidate.get("one_id")
        if not isinstance(one_id, str):
            raise DistributedOneIDError("candidate has no ONE ID")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT revision, document_hash, document_json FROM identities WHERE one_id=?",
                             (one_id,)).fetchone()
            if not row:
                raise DistributedOneIDError("ONE ID is not registered")
            previous = json.loads(row["document_json"])
            if candidate.get("revision") != row["revision"] + 1:
                raise DistributedOneIDError("candidate is stale or skips a revision")
            if not verify_one_id_transition(previous, candidate):
                raise DistributedOneIDError("candidate transition proof is invalid")
            transition = candidate.get("transition", {})
            if transition.get("type") == "threshold_recovery":
                issued = _parse_utc(transition.get("issued_at"))
                current_time = now or datetime.now(timezone.utc)
                if issued.timestamp() > current_time.timestamp() + MAX_CLOCK_SKEW_SECONDS:
                    raise DistributedOneIDError("recovery approvals are issued in the future")
                if current_time.timestamp() > issued.timestamp() + MAX_REQUEST_LIFETIME_SECONDS:
                    raise DistributedOneIDError("recovery approvals have expired")
                if not isinstance(request_id, str) or not 22 <= len(request_id) <= 128 or not request_id.isascii() or not all(ch.isalnum() or ch in "-_" for ch in request_id):
                    raise DistributedOneIDError("invalid recovery request_id")
                if transition.get("nonce") != request_id:
                    raise DistributedOneIDError("recovery request_id does not match signed transition nonce")
                if request_id in (r[0] for r in db.execute(
                    "SELECT request_id FROM consumed_requests WHERE request_id=?", (request_id,)
                )):
                    raise DistributedOneIDError("recovery request_id has already been consumed")
                statement_hash = _document_hash({
                    "one_id": one_id,
                    "previous_revision": previous["revision"],
                    "previous_document_hash": row["document_hash"],
                    "new_revision": candidate["revision"],
                    "new_controller_public_key": candidate["controller"]["public_key"],
                    "request_id": request_id,
                })
                db.execute(
                    "INSERT INTO consumed_requests(request_id, one_id, statement_hash, consumed_at) VALUES(?,?,?,?)",
                    (request_id, one_id, statement_hash, (now or datetime.now(timezone.utc)).isoformat()),
                )
            elif request_id is not None:
                raise DistributedOneIDError("request_id is only valid for threshold recovery")
            digest = _document_hash(candidate)
            encoded = json.dumps(candidate, sort_keys=True, separators=(",", ":"))
            db.execute("INSERT INTO transitions(one_id, revision, document_hash, document_json, request_id) VALUES(?,?,?,?,?)",
                       (one_id, candidate["revision"], digest, encoded, request_id))
            db.execute("UPDATE identities SET revision=?, document_hash=?, document_json=? WHERE one_id=?",
                       (candidate["revision"], digest, encoded, one_id))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def history(self, one_id: str) -> list[dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT document_json FROM transitions WHERE one_id=? ORDER BY revision ASC", (one_id,)
            ).fetchall()
            return [json.loads(row["document_json"]) for row in rows]
