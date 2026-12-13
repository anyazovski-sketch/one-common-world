"""BFT-replicated ONE ID sessions and signed-request replay registry.

Every mutation is a deterministic application command in the validator commit
stream. Each node stores the applied state locally, but no node-local write can
create, revoke, or consume a session without BFT finality.
"""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from .bft import value_digest


class IdentitySessionRegistryError(RuntimeError):
    """Invalid or unavailable BFT identity session state."""


class BFTIdentitySessionRegistry:
    consensus_backed = True
    OPERATIONS = {
        "identity.session.create",
        "identity.session.revoke",
        "identity.session.nonce.consume",
    }

    def __init__(self, database: str | Path, identity_registry,
                 submitter: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None):
        self.database = str(database)
        self.identity_registry = identity_registry
        self.submitter = submitter
        if identity_registry is None or not callable(getattr(identity_registry, "get_current", None)):
            raise ValueError("identity_registry must expose get_current")
        Path(self.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS consensus_applied (
                epoch INTEGER NOT NULL, height INTEGER NOT NULL,
                value_hash TEXT NOT NULL, applied_at TEXT NOT NULL,
                PRIMARY KEY(epoch, height)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS identity_sessions (
                token_hash TEXT PRIMARY KEY, one_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
                created_epoch INTEGER NOT NULL, created_height INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS identity_session_nonces (
                one_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at INTEGER NOT NULL,
                created_epoch INTEGER NOT NULL, created_height INTEGER NOT NULL,
                PRIMARY KEY(one_id, nonce)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS identity_session_commands (
                command_id TEXT PRIMARY KEY, command_hash TEXT NOT NULL,
                epoch INTEGER NOT NULL, height INTEGER NOT NULL,
                result TEXT NOT NULL DEFAULT 'applied'
            )""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(identity_session_commands)")}
            if "result" not in columns:
                db.execute("ALTER TABLE identity_session_commands ADD COLUMN result TEXT NOT NULL DEFAULT 'applied'")
            db.execute("CREATE INDEX IF NOT EXISTS identity_sessions_expiry ON identity_sessions(expires_at)")
            db.execute("CREATE INDEX IF NOT EXISTS identity_session_nonces_expiry ON identity_session_nonces(expires_at)")

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def _valid_hash(value: Any) -> bool:
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

    @staticmethod
    def _valid_int(value: Any) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and value >= 0

    @staticmethod
    def _decode_signature(value: Any) -> bytes:
        if not isinstance(value, str) or not value or len(value) > 256:
            raise IdentitySessionRegistryError("invalid controller signature encoding")
        try:
            raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        except Exception as exc:
            raise IdentitySessionRegistryError("invalid controller signature encoding") from exc
        if len(raw) != 64:
            raise IdentitySessionRegistryError("invalid Ed25519 signature length")
        return raw

    @classmethod
    def _verify_controller_signature(cls, document: Mapping[str, Any],
                                     signature: Any, message: bytes) -> None:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from .one_id import _b64d
        try:
            public_key = Ed25519PublicKey.from_public_bytes(
                _b64d(document["controller"]["public_key"], 32))
            public_key.verify(cls._decode_signature(signature), message)
        except (InvalidSignature, ValueError, KeyError, TypeError) as exc:
            raise IdentitySessionRegistryError("controller proof signature is invalid") from exc

    def validate_consensus_command(self, epoch: int, height: int,
                                   command: Mapping[str, Any], digest: str,
                                   historical_replay: bool = False) -> bool:
        if not self._valid_int(epoch) or not self._valid_int(height):
            raise IdentitySessionRegistryError("invalid BFT epoch or height")
        if not isinstance(command, Mapping) or command.get("operation") not in self.OPERATIONS:
            raise IdentitySessionRegistryError("unsupported identity session operation")
        if value_digest(dict(command)) != digest:
            raise IdentitySessionRegistryError("identity session command digest mismatch")
        if not isinstance(command.get("command_id"), str) or not re.fullmatch(
                r"[A-Za-z0-9_-]{20,128}", command["command_id"]):
            raise IdentitySessionRegistryError("invalid identity session command ID")
        with self._connect() as db:
            prior_command = db.execute(
                "SELECT command_hash,epoch,height FROM identity_session_commands WHERE command_id=?",
                (command["command_id"],)).fetchone()
        if prior_command is not None:
            if (prior_command["command_hash"] != digest
                    or prior_command["epoch"] != epoch or prior_command["height"] != height):
                raise IdentitySessionRegistryError("identity session command ID collision")
            return True

        operation = command["operation"]
        common = {"operation", "command_id"}
        if operation == "identity.session.create":
            required = common | {
                "one_id", "token_hash", "controller_public_key", "challenge",
                "controller_signature", "issued_at", "expires_at",
            }
            if set(command) != required:
                raise IdentitySessionRegistryError("malformed identity session create command")
            if not isinstance(command["one_id"], str) or not command["one_id"].startswith("one:"):
                raise IdentitySessionRegistryError("invalid ONE ID")
            if not self._valid_hash(command["token_hash"]):
                raise IdentitySessionRegistryError("invalid session token hash")
            if not isinstance(command["controller_public_key"], str) or not command["controller_public_key"]:
                raise IdentitySessionRegistryError("invalid session controller public key")
            if not self._valid_int(command["issued_at"]) or not self._valid_int(command["expires_at"]):
                raise IdentitySessionRegistryError("invalid session timestamps")
            if not 1 <= command["expires_at"] - command["issued_at"] <= 900:
                raise IdentitySessionRegistryError("session lifetime exceeds the 15-minute policy")
            challenge = command["challenge"]
            if (not isinstance(challenge, Mapping)
                    or set(challenge) != {"domain", "one_id", "nonce", "issued_at", "expires_at"}
                    or challenge.get("domain") != "OCW-ONE-ID-LOGIN-V1"
                    or challenge.get("one_id") != command["one_id"]
                    or not isinstance(challenge.get("nonce"), str)
                    or not 20 <= len(challenge["nonce"]) <= 128
                    or not self._valid_int(challenge.get("issued_at"))
                    or not self._valid_int(challenge.get("expires_at"))
                    or not 1 <= challenge["expires_at"] - challenge["issued_at"] <= 120):
                raise IdentitySessionRegistryError("malformed or expired ONE ID login challenge")
            if not historical_replay:
                now = int(time.time())
                if (challenge["issued_at"] > now + 60 or challenge["expires_at"] < now
                        or now - challenge["issued_at"] > 120):
                    raise IdentitySessionRegistryError("ONE ID login challenge has expired")
            from .one_id import verify_one_id
            document = self.identity_registry.get_current(command["one_id"])
            if not isinstance(document, dict) or not verify_one_id(
                    document, expected_one_id=command["one_id"]):
                raise IdentitySessionRegistryError("session identity is not in the BFT ONE ID registry")
            if document.get("controller", {}).get("public_key") != command["controller_public_key"]:
                raise IdentitySessionRegistryError("session controller key is no longer current")
            import rfc8785
            self._verify_controller_signature(
                document, command["controller_signature"],
                b"OCW-ONE-ID-LOGIN-V1\n" + rfc8785.dumps(dict(challenge)))
            with self._connect() as db:
                if db.execute("SELECT 1 FROM identity_sessions WHERE token_hash=?",
                              (command["token_hash"],)).fetchone():
                    raise IdentitySessionRegistryError("session token hash already exists")
                if (not historical_replay and db.execute(
                        "SELECT 1 FROM identity_session_nonces WHERE one_id=? AND nonce=?",
                        (command["one_id"], "login:" + challenge["nonce"])).fetchone()):
                    raise IdentitySessionRegistryError("ONE ID login challenge has already been consumed")
        elif operation == "identity.session.revoke":
            required = common | {"token_hash", "one_id", "statement", "signature"}
            if set(command) != required or not self._valid_hash(command["token_hash"]):
                raise IdentitySessionRegistryError("malformed identity session revoke command")
            statement = command["statement"]
            if (not isinstance(statement, Mapping)
                    or set(statement) != {"one_id", "token_hash", "timestamp", "nonce"}
                    or statement.get("one_id") != command["one_id"]
                    or statement.get("token_hash") != command["token_hash"]
                    or not self._valid_int(statement.get("timestamp"))
                    or not isinstance(statement.get("nonce"), str)
                    or not 16 <= len(statement["nonce"]) <= 128):
                raise IdentitySessionRegistryError("malformed session revocation proof")
            if not historical_replay and abs(int(time.time()) - statement["timestamp"]) > 60:
                raise IdentitySessionRegistryError("session revocation proof timestamp is stale")
            with self._connect() as db:
                row = db.execute("SELECT one_id,revoked FROM identity_sessions WHERE token_hash=?",
                                 (command["token_hash"],)).fetchone()
                if (not historical_replay and db.execute(
                        "SELECT 1 FROM identity_session_nonces WHERE one_id=? AND nonce=?",
                        (command["one_id"], "revoke:" + statement["nonce"])).fetchone()):
                    raise IdentitySessionRegistryError("session revocation proof has already been consumed")
            if row is None or row["one_id"] != command["one_id"]:
                raise IdentitySessionRegistryError("session to revoke does not belong to this ONE ID")
            from .one_id import verify_one_id
            document = self.identity_registry.get_current(command["one_id"])
            if not isinstance(document, dict) or not verify_one_id(
                    document, expected_one_id=command["one_id"]):
                raise IdentitySessionRegistryError("revocation identity is not in the BFT ONE ID registry")
            import rfc8785
            self._verify_controller_signature(
                document, command["signature"],
                b"OCW-ONE-ID-SESSION-REVOKE-V1\n" + rfc8785.dumps(dict(statement)))
        else:
            required = common | {
                "one_id", "nonce", "request", "signature", "issued_at", "expires_at",
            }
            if set(command) != required:
                raise IdentitySessionRegistryError("malformed identity request nonce command")
            if not isinstance(command["one_id"], str) or not command["one_id"].startswith("one:"):
                raise IdentitySessionRegistryError("invalid ONE ID")
            nonce = command["nonce"]
            if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128:
                raise IdentitySessionRegistryError("invalid request nonce")
            request = command["request"]
            if (not isinstance(request, Mapping)
                    or set(request) != {"one_id", "method", "path", "body_sha256", "timestamp", "nonce"}
                    or request.get("one_id") != command["one_id"]
                    or request.get("nonce") != nonce
                    or not isinstance(request.get("method"), str)
                    or request["method"] not in {"GET", "POST", "PUT", "PATCH", "DELETE"}
                    or not isinstance(request.get("path"), str)
                    or not request["path"].startswith("/")
                    or not isinstance(request.get("body_sha256"), str)
                    or not self._valid_int(request.get("timestamp"))):
                raise IdentitySessionRegistryError("malformed signed request envelope")
            try:
                body_hash = base64.urlsafe_b64decode(
                    request["body_sha256"] + "=" * (-len(request["body_sha256"]) % 4))
            except Exception as exc:
                raise IdentitySessionRegistryError("invalid signed request body hash") from exc
            if len(body_hash) != 32:
                raise IdentitySessionRegistryError("invalid signed request body hash")
            if (not self._valid_int(command["issued_at"])
                    or not self._valid_int(command["expires_at"])
                    or command["issued_at"] != request["timestamp"]
                    or command["expires_at"] - command["issued_at"] != 120):
                raise IdentitySessionRegistryError("invalid signed request timestamps")
            if not historical_replay:
                now = int(time.time())
                if abs(now - request["timestamp"]) > 60:
                    raise IdentitySessionRegistryError("signed request timestamp is outside the 60-second window")
            from .one_id import verify_one_id
            document = self.identity_registry.get_current(command["one_id"])
            if not isinstance(document, dict) or not verify_one_id(
                    document, expected_one_id=command["one_id"]):
                raise IdentitySessionRegistryError("request identity is not in the BFT ONE ID registry")
            import rfc8785
            self._verify_controller_signature(
                document, command["signature"],
                b"OCW-ONE-ID-REQUEST-V1\n" + rfc8785.dumps(dict(request)))
            if not historical_replay:
                with self._connect() as db:
                    if db.execute(
                            "SELECT 1 FROM identity_session_nonces WHERE one_id=? AND nonce=?",
                            (command["one_id"], "request:" + nonce)).fetchone():
                        raise IdentitySessionRegistryError("signed request nonce already consumed")
        return True

    def apply_consensus_command(self, epoch: int, height: int,
                                command: Mapping[str, Any], digest: str) -> bool:
        self.validate_consensus_command(epoch, height, command, digest, historical_replay=True)
        command_id = command["command_id"]
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            ledger = db.execute(
                "SELECT value_hash FROM consensus_applied WHERE epoch=? AND height=?",
                (epoch, height)).fetchone()
            if ledger is not None and ledger["value_hash"] != digest:
                db.rollback()
                raise IdentitySessionRegistryError("conflicting command at an occupied BFT height")
            if ledger is None:
                db.execute(
                    "INSERT INTO consensus_applied(epoch,height,value_hash,applied_at) "
                    "VALUES(?,?,?,datetime('now'))",
                    (epoch, height, digest))
            prior = db.execute(
                "SELECT command_hash FROM identity_session_commands WHERE command_id=?",
                (command_id,)).fetchone()
            if prior is not None:
                if prior["command_hash"] != digest:
                    db.rollback()
                    raise IdentitySessionRegistryError("identity session command ID collision")
                db.commit()
                return False
            operation = command["operation"]
            if operation == "identity.session.create":
                challenge_nonce = "login:" + command["challenge"]["nonce"]
                duplicate_challenge = db.execute(
                    "SELECT 1 FROM identity_session_nonces WHERE one_id=? AND nonce=?",
                    (command["one_id"], challenge_nonce)).fetchone()
                if duplicate_challenge:
                    db.execute(
                        "INSERT INTO identity_session_commands(command_id,command_hash,epoch,height,result) "
                        "VALUES(?,?,?,?,?)",
                        (command_id, digest, epoch, height, "rejected_replay"))
                    db.commit()
                    return False
                db.execute(
                    "INSERT INTO identity_session_nonces(one_id,nonce,expires_at,created_epoch,created_height) "
                    "VALUES(?,?,?,?,?)",
                    (command["one_id"], challenge_nonce, command["challenge"]["expires_at"], epoch, height))
                db.execute(
                    "INSERT INTO identity_sessions(token_hash,one_id,expires_at,revoked,created_epoch,created_height) "
                    "VALUES(?,?,?,0,?,?)",
                    (command["token_hash"], command["one_id"], command["expires_at"], epoch, height))
            elif operation == "identity.session.revoke":
                statement = command["statement"]
                revoke_nonce = "revoke:" + statement["nonce"]
                duplicate = db.execute(
                    "SELECT 1 FROM identity_session_nonces WHERE one_id=? AND nonce=?",
                    (command["one_id"], revoke_nonce)).fetchone()
                if duplicate:
                    db.execute(
                        "INSERT INTO identity_session_commands(command_id,command_hash,epoch,height,result) "
                        "VALUES(?,?,?,?,?)",
                        (command_id, digest, epoch, height, "rejected_replay"))
                    db.commit()
                    return False
                cursor = db.execute(
                    "UPDATE identity_sessions SET revoked=1 WHERE token_hash=? AND one_id=? AND revoked=0",
                    (command["token_hash"], command["one_id"]))
                if cursor.rowcount != 1:
                    exists = db.execute(
                        "SELECT 1 FROM identity_sessions WHERE token_hash=? AND one_id=?",
                        (command["token_hash"], command["one_id"])).fetchone()
                    if exists is None:
                        db.rollback()
                        raise IdentitySessionRegistryError("session disappeared during revocation")
                db.execute(
                    "INSERT INTO identity_session_nonces(one_id,nonce,expires_at,created_epoch,created_height) "
                    "VALUES(?,?,?,?,?)",
                    (command["one_id"], revoke_nonce, statement["timestamp"] + 120, epoch, height))
            else:
                request_nonce = "request:" + command["nonce"]
                duplicate = db.execute(
                    "SELECT 1 FROM identity_session_nonces WHERE one_id=? AND nonce=?",
                    (command["one_id"], request_nonce)).fetchone()
                if duplicate:
                    db.execute(
                        "INSERT INTO identity_session_commands(command_id,command_hash,epoch,height,result) "
                        "VALUES(?,?,?,?,?)",
                        (command_id, digest, epoch, height, "rejected_replay"))
                    db.commit()
                    return False
                db.execute(
                    "INSERT INTO identity_session_nonces(one_id,nonce,expires_at,created_epoch,created_height) "
                    "VALUES(?,?,?,?,?)",
                    (command["one_id"], request_nonce, command["expires_at"], epoch, height))
            db.execute(
                "INSERT INTO identity_session_commands(command_id,command_hash,epoch,height,result) "
                "VALUES(?,?,?,?,?)",
                (command_id, digest, epoch, height, "applied"))
            db.commit()
            return True

    def command_applied(self, command_id: str) -> bool:
        with self._connect() as db:
            return db.execute("SELECT 1 FROM identity_session_commands WHERE command_id=?",
                              (command_id,)).fetchone() is not None

    def command_result(self, command_id: str) -> str | None:
        with self._connect() as db:
            row = db.execute("SELECT result FROM identity_session_commands WHERE command_id=?",
                             (command_id,)).fetchone()
        return row["result"] if row else None

    def get_session(self, token_hash: str, now: int) -> str | None:
        if not self._valid_hash(token_hash):
            raise ValueError("token_hash must be a SHA-256 hex digest")
        with self._connect() as db:
            row = db.execute(
                "SELECT one_id FROM identity_sessions WHERE token_hash=? AND expires_at>? AND revoked=0",
                (token_hash, now)).fetchone()
        return row["one_id"] if row else None

    def create_session(self, token_hash: str, one_id: str, expires_at: int,
                       controller_public_key: str | None = None,
                       challenge: Mapping[str, Any] | None = None,
                       controller_signature: str | None = None) -> None:
        now = int(time.time())
        command = {
            "operation": "identity.session.create",
            "command_id": secrets.token_urlsafe(24),
            "one_id": one_id,
            "token_hash": token_hash,
            "controller_public_key": controller_public_key,
            "challenge": dict(challenge or {}),
            "controller_signature": controller_signature,
            "issued_at": now,
            "expires_at": expires_at,
        }
        try:
            self._submit(command)
        except Exception as exc:
            if "already been consumed" in str(exc):
                raise IdentitySessionRegistryError("ONE ID login challenge has already been consumed") from exc
            raise
        if self.command_result(command["command_id"]) != "applied":
            raise IdentitySessionRegistryError("ONE ID login challenge has already been consumed")

    def revoke_session(self, token_hash: str, one_id: str | None = None,
                       statement: Mapping[str, Any] | None = None,
                       signature: str | None = None) -> bool:
        if not self._valid_hash(token_hash):
            raise ValueError("token_hash must be a SHA-256 hex digest")
        with self._connect() as db:
            row = db.execute("SELECT one_id,revoked FROM identity_sessions WHERE token_hash=?",
                             (token_hash,)).fetchone()
        if row is None or row["revoked"]:
            return False
        if one_id != row["one_id"] or not isinstance(statement, Mapping) or not signature:
            raise IdentitySessionRegistryError("controller-signed revocation proof is required")
        command = {
            "operation": "identity.session.revoke",
            "command_id": secrets.token_urlsafe(24),
            "token_hash": token_hash,
            "one_id": one_id,
            "statement": dict(statement),
            "signature": signature,
        }
        try:
            self._submit(command)
        except Exception as exc:
            if "already been consumed" in str(exc):
                return False
            raise
        return self.command_result(command["command_id"]) == "applied"

    def consume_nonce(self, one_id: str, nonce: str, expires_at: int, now: int,
                      request_envelope: Mapping[str, Any] | None = None,
                      signature: str | None = None) -> bool:
        command = {
            "operation": "identity.session.nonce.consume",
            "command_id": secrets.token_urlsafe(24),
            "one_id": one_id,
            "nonce": nonce,
            "request": dict(request_envelope or {}),
            "signature": signature,
            "issued_at": now,
            "expires_at": expires_at,
        }
        try:
            self._submit(command)
        except Exception as exc:
            if "already consumed" in str(exc):
                return False
            raise
        return self.command_result(command["command_id"]) == "applied"

    def _submit(self, command: dict[str, Any]) -> None:
        if not callable(self.submitter):
            raise IdentitySessionRegistryError("BFT session command submitter is not configured")
        result = self.submitter(command)
        if not isinstance(result, Mapping) or result.get("status") != "finalized":
            raise IdentitySessionRegistryError("BFT session command was not finalized")
        if not self.command_applied(command["command_id"]):
            raise IdentitySessionRegistryError("BFT finality returned before local session state application")

    def close(self) -> None:
        return None
