"""BFT-replicated ONE ID sessions and signed-request replay registry.

Every mutation is a deterministic application command in the validator commit
stream. Each node stores the applied state locally, but no node-local write can
create, revoke, or consume a session without BFT finality.
"""
from __future__ import annotations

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

    def validate_consensus_command(self, epoch: int, height: int,
                                   command: Mapping[str, Any], digest: str) -> bool:
        if not self._valid_int(epoch) or not self._valid_int(height):
            raise IdentitySessionRegistryError("invalid BFT epoch or height")
        if not isinstance(command, Mapping) or command.get("operation") not in self.OPERATIONS:
            raise IdentitySessionRegistryError("unsupported identity session operation")
        if value_digest(dict(command)) != digest:
            raise IdentitySessionRegistryError("identity session command digest mismatch")
        with self._connect() as db:
            prior_command = db.execute(
                "SELECT command_hash FROM identity_session_commands WHERE command_id=?",
                (command["command_id"],)).fetchone()
        if prior_command is not None:
            if prior_command["command_hash"] != digest:
                raise IdentitySessionRegistryError("identity session command ID collision")
            return True
        operation = command["operation"]
        common = {"operation", "command_id"}
        if not isinstance(command.get("command_id"), str) or not re.fullmatch(
                r"[A-Za-z0-9_-]{20,128}", command["command_id"]):
            raise IdentitySessionRegistryError("invalid identity session command ID")
        if operation == "identity.session.create":
            if set(command) != common | {"one_id", "token_hash", "controller_public_key", "issued_at", "expires_at"}:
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
            from .one_id import verify_one_id
            document = self.identity_registry.get_current(command["one_id"])
            if not isinstance(document, dict) or not verify_one_id(
                    document, expected_one_id=command["one_id"]):
                raise IdentitySessionRegistryError("session identity is not in the BFT ONE ID registry")
            if document.get("controller", {}).get("public_key") != command["controller_public_key"]:
                raise IdentitySessionRegistryError("session controller key is no longer current")
            with self._connect() as db:
                if db.execute("SELECT 1 FROM identity_sessions WHERE token_hash=?",
                              (command["token_hash"],)).fetchone():
                    raise IdentitySessionRegistryError("session token hash already exists")
        elif operation == "identity.session.revoke":
            if set(command) != common | {"token_hash"} or not self._valid_hash(command["token_hash"]):
                raise IdentitySessionRegistryError("malformed identity session revoke command")
            with self._connect() as db:
                row = db.execute("SELECT revoked FROM identity_sessions WHERE token_hash=?",
                                 (command["token_hash"],)).fetchone()
            if row is None:
                raise IdentitySessionRegistryError("session to revoke does not exist in replicated state")
        else:
            if set(command) != common | {"one_id", "nonce", "issued_at", "expires_at"}:
                raise IdentitySessionRegistryError("malformed identity request nonce command")
            if not isinstance(command["one_id"], str) or not command["one_id"].startswith("one:"):
                raise IdentitySessionRegistryError("invalid ONE ID")
            nonce = command["nonce"]
            if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128:
                raise IdentitySessionRegistryError("invalid request nonce")
            if not self._valid_int(command["issued_at"]) or not self._valid_int(command["expires_at"]):
                raise IdentitySessionRegistryError("invalid nonce timestamps")
            if not 1 <= command["expires_at"] - command["issued_at"] <= 120:
                raise IdentitySessionRegistryError("request nonce lifetime exceeds policy")
            from .one_id import verify_one_id
            document = self.identity_registry.get_current(command["one_id"])
            if not isinstance(document, dict) or not verify_one_id(
                    document, expected_one_id=command["one_id"]):
                raise IdentitySessionRegistryError("request identity is not in the BFT ONE ID registry")

        return True

    def apply_consensus_command(self, epoch: int, height: int,
                                command: Mapping[str, Any], digest: str) -> bool:
        self.validate_consensus_command(epoch, height, command, digest)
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
                db.execute(
                    "INSERT INTO identity_sessions(token_hash,one_id,expires_at,revoked,created_epoch,created_height) "
                    "VALUES(?,?,?,0,?,?)",
                    (command["token_hash"], command["one_id"], command["expires_at"], epoch, height))
            elif operation == "identity.session.revoke":
                cursor = db.execute(
                    "UPDATE identity_sessions SET revoked=1 WHERE token_hash=? AND revoked=0",
                    (command["token_hash"],))
                if cursor.rowcount != 1:
                    # An already revoked session is an idempotent state transition.
                    exists = db.execute("SELECT 1 FROM identity_sessions WHERE token_hash=?",
                                        (command["token_hash"],)).fetchone()
                    if exists is None:
                        db.rollback()
                        raise IdentitySessionRegistryError("session disappeared during revocation")
            else:
                duplicate = db.execute(
                    "SELECT 1 FROM identity_session_nonces WHERE one_id=? AND nonce=?",
                    (command["one_id"], command["nonce"])).fetchone()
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
                    (command["one_id"], command["nonce"], command["expires_at"], epoch, height))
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
                       controller_public_key: str | None = None) -> None:
        now = int(time.time())
        command = {
            "operation": "identity.session.create",
            "command_id": secrets.token_urlsafe(24),
            "one_id": one_id,
            "token_hash": token_hash,
            "controller_public_key": controller_public_key,
            "issued_at": now,
            "expires_at": expires_at,
        }
        self._submit(command)

    def revoke_session(self, token_hash: str) -> bool:
        if not self._valid_hash(token_hash):
            raise ValueError("token_hash must be a SHA-256 hex digest")
        with self._connect() as db:
            row = db.execute("SELECT revoked FROM identity_sessions WHERE token_hash=?",
                             (token_hash,)).fetchone()
        if row is None or row["revoked"]:
            return False
        command = {
            "operation": "identity.session.revoke",
            "command_id": secrets.token_urlsafe(24),
            "token_hash": token_hash,
        }
        self._submit(command)
        return True

    def consume_nonce(self, one_id: str, nonce: str, expires_at: int, now: int) -> bool:
        command = {
            "operation": "identity.session.nonce.consume",
            "command_id": secrets.token_urlsafe(24),
            "one_id": one_id,
            "nonce": nonce,
            "issued_at": now,
            "expires_at": expires_at,
        }
        self._submit(command)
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
