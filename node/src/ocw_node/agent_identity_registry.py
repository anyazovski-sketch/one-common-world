"""BFT-finalized AI-agent admission registry.

A verifier credential is evidence for a proposed admission, not an admission
grant. Every replica validates the proposal before voting and mutates its local
registry only after the BFT commit callback or verified certificate replay.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature

from .agent_verification_network import (
    AgentNetworkError, REVOCATION_DOMAIN, _b64d, verify_network_credential,
)
from .one_id import verify_one_id

ADMISSION_OPERATIONS = {"agent.identity.admit", "agent.identity.revoke"}


class AgentAdmissionError(ValueError):
    """Invalid agent admission command or registry state."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: str) -> datetime:
    if not isinstance(value, str):
        raise AgentAdmissionError("timestamp must be a string")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AgentAdmissionError("invalid RFC3339 timestamp") from exc
    if result.tzinfo is None:
        raise AgentAdmissionError("timestamp must include timezone")
    return result.astimezone(timezone.utc)


class AgentIdentityAdmissionRegistry:
    """Replica-local projection of BFT-finalized AI-agent admission state."""

    def __init__(self, database: str | Path, one_id_registry,
                 trusted_verifiers: Mapping[str, Any], verifier_quorum: int,
                 coordinator_id: str):
        if not isinstance(trusted_verifiers, Mapping) or len(trusted_verifiers) < 4:
            raise AgentAdmissionError("at least four pinned verifier keys are required")
        if len({key.public_bytes_raw() if hasattr(key, "public_bytes_raw") else
                key.public_bytes(__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.Raw,
                                 __import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.Raw)
                for key in trusted_verifiers.values()}) != len(trusted_verifiers):
            raise AgentAdmissionError("verifier public keys must be distinct")
        minimum = (2 * len(trusted_verifiers)) // 3 + 1
        if isinstance(verifier_quorum, bool) or not isinstance(verifier_quorum, int) or verifier_quorum < minimum or verifier_quorum > len(trusted_verifiers):
            raise AgentAdmissionError("verifier quorum must be floor(2N/3)+1 or greater")
        if coordinator_id not in trusted_verifiers:
            raise AgentAdmissionError("coordinator is not in the pinned verifier set")
        self.database = str(database)
        self.one_id_registry = one_id_registry
        self.trusted_verifiers = dict(trusted_verifiers)
        self.verifier_quorum = verifier_quorum
        self.coordinator_id = coordinator_id
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS agent_admission (
                    one_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    credential_json BLOB NOT NULL,
                    identity_revision INTEGER NOT NULL,
                    credential_revision INTEGER NOT NULL,
                    bft_epoch INTEGER NOT NULL,
                    bft_height INTEGER NOT NULL,
                    value_hash TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_admission_history (
                    one_id TEXT NOT NULL,
                    bft_epoch INTEGER NOT NULL,
                    bft_height INTEGER NOT NULL,
                    value_hash TEXT NOT NULL,
                    command_json BLOB NOT NULL,
                    PRIMARY KEY(bft_epoch,bft_height)
                );
                CREATE TABLE IF NOT EXISTS agent_admission_revocation_nonces (
                    nonce TEXT PRIMARY KEY,
                    one_id TEXT NOT NULL,
                    credential_id TEXT NOT NULL
                );
            """)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def validate_consensus_command(self, epoch: int, height: int,
                                   command: Mapping[str, Any], value_hash: str) -> None:
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise AgentAdmissionError("invalid BFT epoch")
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise AgentAdmissionError("invalid BFT height")
        if not isinstance(command, Mapping) or command.get("operation") not in ADMISSION_OPERATIONS:
            raise AgentAdmissionError("unsupported agent admission operation")
        if hashlib.sha256(rfc8785.dumps(dict(command))).hexdigest() != value_hash:
            raise AgentAdmissionError("BFT command hash mismatch")
        operation = command["operation"]
        if operation == "agent.identity.admit":
            if set(command) != {"operation", "identity_document", "credential"}:
                raise AgentAdmissionError("admission command has unexpected fields")
            identity = command["identity_document"]
            credential = command["credential"]
            if not isinstance(identity, Mapping) or not verify_one_id(identity):
                raise AgentAdmissionError("admission requires a valid signed ONE ID")
            if identity.get("participant_type") != "ai_agent":
                raise AgentAdmissionError("only an AI-agent ONE ID may use this admission operation")
            current = self.one_id_registry.get_current(identity["one_id"])
            if current is None or current.get("revision") != identity.get("revision"):
                raise AgentAdmissionError("AI-agent ONE ID must already be present at its current revision in the BFT identity registry")
            if current != dict(identity):
                raise AgentAdmissionError("admission identity differs from the BFT identity registry document")
            try:
                verify_network_credential(
                    credential, self.trusted_verifiers, self.verifier_quorum,
                    expected_coordinator_id=self.coordinator_id,
                )
            except (AgentNetworkError, TypeError, KeyError) as exc:
                raise AgentAdmissionError("verifier credential rejected: " + str(exc)) from exc
            if credential.get("one_id") != identity["one_id"]:
                raise AgentAdmissionError("credential belongs to a different ONE ID")
            with closing(self._connect()) as db:
                row = db.execute("SELECT credential_revision,status FROM agent_admission WHERE one_id=?",
                                 (identity["one_id"],)).fetchone()
            if row and credential["credential_revision"] != row[0] + 1:
                raise AgentAdmissionError("credential revision must advance exactly once")
        else:
            if set(command) != {"operation", "identity_document", "statement", "signature"}:
                raise AgentAdmissionError("revocation command has unexpected fields")
            identity, statement, signature = command["identity_document"], command["statement"], command["signature"]
            if not isinstance(identity, Mapping) or not verify_one_id(identity):
                raise AgentAdmissionError("revocation requires a valid signed ONE ID")
            if identity.get("participant_type") != "ai_agent":
                raise AgentAdmissionError("revocation target must be an AI-agent ONE ID")
            current = self.one_id_registry.get_current(identity["one_id"])
            if current is None or current.get("revision") != identity.get("revision") or current != dict(identity):
                raise AgentAdmissionError("revocation identity is not the current BFT-registered ONE ID")
            required = {"one_id", "credential_id", "reason_code", "issued_at", "nonce"}
            if not isinstance(statement, Mapping) or set(statement) != required:
                raise AgentAdmissionError("malformed controller revocation statement")
            if statement["one_id"] != identity["one_id"] or not isinstance(statement["credential_id"], str):
                raise AgentAdmissionError("revocation statement targets another identity or credential")
            if not isinstance(statement["nonce"], str) or len(statement["nonce"]) < 16:
                raise AgentAdmissionError("revocation nonce is invalid")
            if (not isinstance(statement["reason_code"], str)
                    or not 1 <= len(statement["reason_code"]) <= 64):
                raise AgentAdmissionError("revocation reason code is invalid")
            with closing(self._connect()) as db:
                if db.execute("SELECT 1 FROM agent_admission_revocation_nonces WHERE nonce=?",
                              (statement["nonce"],)).fetchone():
                    raise AgentAdmissionError("revocation nonce has already been consumed")
            issued = _parse_time(statement["issued_at"])
            if abs((_utc_now() - issued).total_seconds()) > 300:
                raise AgentAdmissionError("revocation statement is outside its five-minute window")
            try:
                from .agent_verification_network import _public_key
                _public_key(identity["controller"]["public_key"]).verify(
                    _b64d(signature, 64), REVOCATION_DOMAIN + rfc8785.dumps(dict(statement))
                )
            except (InvalidSignature, ValueError, TypeError) as exc:
                raise AgentAdmissionError("revocation lacks a valid ONE ID controller signature") from exc
            with closing(self._connect()) as db:
                row = db.execute("SELECT credential_json,status FROM agent_admission WHERE one_id=?",
                                 (identity["one_id"],)).fetchone()
            if row is None:
                raise AgentAdmissionError("agent has no BFT admission record")
            prior = json.loads(row[0])
            if statement["credential_id"] != prior.get("challenge_id"):
                raise AgentAdmissionError("revocation does not target the currently admitted credential")

    def apply_consensus_command(self, epoch: int, height: int,
                                command: Mapping[str, Any], value_hash: str) -> bool:
        with closing(self._connect()) as db:
            prior = db.execute(
                "SELECT value_hash FROM agent_admission_history WHERE bft_epoch=? AND bft_height=?",
                (epoch, height),
            ).fetchone()
        if prior is not None:
            if prior[0] != value_hash:
                raise AgentAdmissionError("conflicting BFT command at an occupied registry height")
            return False
        self.validate_consensus_command(epoch, height, command, value_hash)
        one_id = command["identity_document"]["one_id"]
        now = _utc_now().isoformat(timespec="microseconds").replace("+00:00", "Z")
        encoded = rfc8785.dumps(dict(command))
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT value_hash FROM agent_admission_history WHERE bft_epoch=? AND bft_height=?",
                (epoch, height),
            ).fetchone()
            if existing:
                if existing[0] != value_hash:
                    db.rollback()
                    raise AgentAdmissionError("conflicting BFT command at an occupied registry height")
                db.commit()
                return False
            if command["operation"] == "agent.identity.admit":
                credential = command["credential"]
                db.execute("""
                    INSERT INTO agent_admission VALUES(?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(one_id) DO UPDATE SET status='active',
                    credential_json=excluded.credential_json,
                    identity_revision=excluded.identity_revision,
                    credential_revision=excluded.credential_revision,
                    bft_epoch=excluded.bft_epoch,bft_height=excluded.bft_height,
                    value_hash=excluded.value_hash,updated_at=excluded.updated_at
                """, (one_id, "active", rfc8785.dumps(dict(credential)),
                      command["identity_document"]["revision"], credential["credential_revision"],
                      epoch, height, value_hash, now))
            else:
                statement = command["statement"]
                db.execute("INSERT INTO agent_admission_revocation_nonces VALUES(?,?,?)",
                           (statement["nonce"], one_id, statement["credential_id"]))
                db.execute("UPDATE agent_admission SET status='revoked',bft_epoch=?,bft_height=?,value_hash=?,updated_at=? WHERE one_id=?",
                           (epoch, height, value_hash, now, one_id))
            db.execute("INSERT INTO agent_admission_history VALUES(?,?,?,?,?)",
                       (one_id, epoch, height, value_hash, encoded))
            db.commit()
        return True

    def status(self, one_id: str) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT status,credential_json,identity_revision,credential_revision,bft_epoch,bft_height,value_hash,updated_at "
                "FROM agent_admission WHERE one_id=?", (one_id,)
            ).fetchone()
        if row is None:
            return {"one_id": one_id, "status": "not_admitted"}
        status, credential_raw, identity_revision, credential_revision, epoch, height, value_hash, updated_at = row
        credential = json.loads(credential_raw)
        if status == "active":
            current_identity = self.one_id_registry.get_current(one_id)
            if (current_identity is None or current_identity.get("revision") != identity_revision):
                status = "identity_revision_stale"
            else:
                try:
                    verify_network_credential(credential, self.trusted_verifiers, self.verifier_quorum,
                                              expected_coordinator_id=self.coordinator_id)
                except AgentNetworkError:
                    status = "expired_or_invalid"
        return {"one_id": one_id, "status": status, "identity_revision": identity_revision,
                "credential_revision": credential_revision, "bft_epoch": epoch,
                "bft_height": height, "bft_value_hash": value_hash, "updated_at": updated_at}

    def require_admitted(self, one_id: str) -> dict[str, Any]:
        result = self.status(one_id)
        if result["status"] != "active":
            raise AgentAdmissionError("AI agent is not admitted by the current BFT registry: " + result["status"])
        return result
