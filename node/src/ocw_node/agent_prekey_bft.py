"""BFT-finalized, replica-applied ONE Messenger one-time-prekey claim journal.

Only public prekey material and claim metadata enter consensus. Private X25519
keys remain exclusively on participant devices.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
from pathlib import Path
from typing import Any, Mapping

import rfc8785

from .bft import value_digest
from .agent_x3dh import verify_prekey_bundle
from .one_id import verify_one_id, _public_key_from_text


class BFTPrekeyClaimError(ValueError):
    """Invalid or unavailable BFT prekey claim state."""


class BFTAgentPrekeyClaimRegistry:
    OPERATIONS = {"agent.prekey.publish", "agent.prekey.claim"}

    def __init__(self, database: str | Path, identity_registry):
        self.database = str(database)
        self.identity_registry = identity_registry
        Path(self.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.database) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS agent_prekey_claims(
                    one_id TEXT NOT NULL, revision INTEGER NOT NULL, key_id TEXT NOT NULL,
                    claim_id TEXT NOT NULL, requester_one_id TEXT NOT NULL,
                    public_key TEXT NOT NULL, epoch INTEGER NOT NULL, height INTEGER NOT NULL,
                    value_hash TEXT NOT NULL,
                    PRIMARY KEY(one_id,revision,key_id),
                    UNIQUE(one_id,revision,claim_id)
                );
                CREATE TABLE IF NOT EXISTS agent_prekey_claim_commands(
                    command_id TEXT PRIMARY KEY, command_hash TEXT NOT NULL,
                    epoch INTEGER NOT NULL, height INTEGER NOT NULL,
                    result TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_prekey_bundle_anchors(
                    one_id TEXT NOT NULL, revision INTEGER NOT NULL,
                    bundle_hash TEXT NOT NULL,
                    PRIMARY KEY(one_id,revision)
                );
                CREATE TABLE IF NOT EXISTS agent_prekey_bundles(
                    one_id TEXT PRIMARY KEY, revision INTEGER NOT NULL,
                    bundle_json TEXT NOT NULL, identity_json TEXT NOT NULL,
                    bundle_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_prekey_claim_applied(
                    epoch INTEGER NOT NULL, height INTEGER NOT NULL,
                    value_hash TEXT NOT NULL, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY(epoch,height)
                );
            """)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def _valid_position(epoch: Any, height: Any) -> bool:
        return (isinstance(epoch, int) and not isinstance(epoch, bool) and epoch >= 0
                and isinstance(height, int) and not isinstance(height, bool) and height >= 0)

    def validate_publish_command(self, epoch: int, height: int,
                                 command: Mapping[str, Any], digest: str) -> bool:
        if not self._valid_position(epoch, height) or value_digest(dict(command)) != digest:
            raise BFTPrekeyClaimError("invalid BFT prekey publication position or digest")
        if set(command) != {"operation", "command_id", "bundle", "identity_document"}:
            raise BFTPrekeyClaimError("malformed BFT prekey publication command")
        command_id = command["command_id"]
        if not isinstance(command_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{20,128}", command_id):
            raise BFTPrekeyClaimError("invalid prekey publication command ID")
        identity, bundle = command["identity_document"], command["bundle"]
        if not isinstance(identity, Mapping) or not verify_one_id(identity):
            raise BFTPrekeyClaimError("prekey publication ONE ID signature is invalid")
        one_id = identity["one_id"]
        current = self.identity_registry.get_current(one_id)
        if not isinstance(current, Mapping) or dict(current) != dict(identity):
            raise BFTPrekeyClaimError("prekey publication identity is not current in BFT registry")
        if (not verify_prekey_bundle(bundle, identity) or bundle.get("one_id") != one_id
                or bundle.get("claim_protocol") != "ocw-bft-prekey-claims-v1"):
            raise BFTPrekeyClaimError("invalid or pre-cutover signed prekey bundle")
        bundle_hash = hashlib.sha256(rfc8785.dumps(dict(bundle))).hexdigest()
        with self._connect() as db:
            prior_command = db.execute(
                "SELECT command_hash,epoch,height FROM agent_prekey_claim_commands WHERE command_id=?",
                (command_id,)).fetchone()
            if prior_command is not None and (
                    prior_command["command_hash"] != digest or prior_command["epoch"] != epoch
                    or prior_command["height"] != height):
                raise BFTPrekeyClaimError("prekey publication command ID collision")
            anchor = db.execute(
                "SELECT bundle_hash FROM agent_prekey_bundle_anchors WHERE one_id=? AND revision=?",
                (one_id, bundle["revision"])).fetchone()
            if anchor is not None and anchor["bundle_hash"] != bundle_hash:
                raise BFTPrekeyClaimError("conflicting signed bundle at an already published revision")
            latest = db.execute(
                "SELECT MAX(revision) AS revision FROM agent_prekey_bundle_anchors WHERE one_id=?",
                (one_id,)).fetchone()["revision"]
            if latest is not None and bundle["revision"] < latest:
                raise BFTPrekeyClaimError("stale prekey bundle revision")
        return True

    def apply_publish_command(self, epoch: int, height: int,
                              command: Mapping[str, Any], digest: str) -> bool:
        self.validate_publish_command(epoch, height, command, digest)
        identity, bundle = command["identity_document"], command["bundle"]
        one_id, revision = identity["one_id"], bundle["revision"]
        bundle_hash = hashlib.sha256(rfc8785.dumps(dict(bundle))).hexdigest()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            slot = db.execute(
                "SELECT value_hash FROM agent_prekey_claim_applied WHERE epoch=? AND height=?",
                (epoch, height)).fetchone()
            if slot is not None and slot["value_hash"] != digest:
                db.rollback()
                raise BFTPrekeyClaimError("conflicting prekey command at occupied BFT height")
            if slot is None:
                db.execute("INSERT INTO agent_prekey_claim_applied(epoch,height,value_hash) VALUES(?,?,?)",
                           (epoch, height, digest))
            prior = db.execute(
                "SELECT command_hash FROM agent_prekey_claim_commands WHERE command_id=?",
                (command["command_id"],)).fetchone()
            if prior is not None:
                if prior["command_hash"] != digest:
                    db.rollback()
                    raise BFTPrekeyClaimError("prekey publication command ID collision")
                db.commit()
                return False
            anchor = db.execute(
                "SELECT bundle_hash FROM agent_prekey_bundle_anchors WHERE one_id=? AND revision=?",
                (one_id, revision)).fetchone()
            if anchor is not None and anchor["bundle_hash"] != bundle_hash:
                db.rollback()
                raise BFTPrekeyClaimError("conflicting signed bundle at an already published revision")
            latest = db.execute(
                "SELECT MAX(revision) AS revision FROM agent_prekey_bundle_anchors WHERE one_id=?",
                (one_id,)).fetchone()["revision"]
            if latest is not None and revision < latest:
                db.rollback()
                raise BFTPrekeyClaimError("stale prekey bundle revision")
            if anchor is None:
                db.execute("INSERT INTO agent_prekey_bundle_anchors(one_id,revision,bundle_hash) VALUES(?,?,?)",
                           (one_id, revision, bundle_hash))
            db.execute("""INSERT INTO agent_prekey_bundles(one_id,revision,bundle_json,identity_json,bundle_hash)
                VALUES(?,?,?,?,?) ON CONFLICT(one_id) DO UPDATE SET revision=excluded.revision,
                bundle_json=excluded.bundle_json,identity_json=excluded.identity_json,bundle_hash=excluded.bundle_hash
                WHERE excluded.revision >= agent_prekey_bundles.revision""",
                (one_id, revision, rfc8785.dumps(dict(bundle)).decode(),
                 rfc8785.dumps(dict(identity)).decode(), bundle_hash))
            db.execute("""INSERT INTO agent_prekey_claim_commands
                (command_id,command_hash,epoch,height,result) VALUES(?,?,?,?,?)""",
                (command["command_id"], digest, epoch, height, "published"))
            db.commit()
        return True

    def get_published_bundle(self, one_id: str) -> dict | None:
        with self._connect() as db:
            row = db.execute("SELECT bundle_json,identity_json FROM agent_prekey_bundles WHERE one_id=?",
                             (one_id,)).fetchone()
        if row is None:
            return None
        bundle, identity = json.loads(row["bundle_json"]), json.loads(row["identity_json"])
        if not verify_prekey_bundle(bundle, identity):
            raise BFTPrekeyClaimError("BFT prekey bundle projection failed signature verification")
        return {"bundle": bundle, "identity_document": identity,
                "available_one_time_prekey_ids": sorted(
                    item["key_id"] for item in bundle["one_time_prekeys"]
                    if item["key_id"] not in self.claimed_ids(one_id, bundle["revision"]))}

    def validate_consensus_command(self, epoch: int, height: int,
                                   command: Mapping[str, Any], digest: str) -> bool:
        if isinstance(command, Mapping) and command.get("operation") == "agent.prekey.publish":
            return self.validate_publish_command(epoch, height, command, digest)
        if not self._valid_position(epoch, height):
            raise BFTPrekeyClaimError("invalid BFT epoch or height")
        if not isinstance(command, Mapping) or command.get("operation") not in self.OPERATIONS:
            raise BFTPrekeyClaimError("unsupported BFT prekey operation")
        if value_digest(dict(command)) != digest:
            raise BFTPrekeyClaimError("BFT prekey command digest mismatch")
        required = {"operation", "command_id", "bundle", "identity_document",
                    "requester_identity", "revision", "key_id", "claim_id",
                    "request_signature"}
        if set(command) != required:
            raise BFTPrekeyClaimError("malformed BFT prekey claim command")
        command_id = command["command_id"]
        if not isinstance(command_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{20,128}", command_id):
            raise BFTPrekeyClaimError("invalid prekey command ID")
        target, requester, bundle = (command["identity_document"],
                                     command["requester_identity"], command["bundle"])
        if not isinstance(target, Mapping) or not verify_one_id(target):
            raise BFTPrekeyClaimError("prekey target identity signature is invalid")
        if not isinstance(requester, Mapping) or not verify_one_id(requester):
            raise BFTPrekeyClaimError("prekey requester identity signature is invalid")
        one_id = target["one_id"]
        current_target = self.identity_registry.get_current(one_id)
        current_requester = self.identity_registry.get_current(requester["one_id"])
        if not isinstance(current_target, Mapping) or dict(current_target) != dict(target):
            raise BFTPrekeyClaimError("prekey target is not the current BFT ONE ID revision")
        if not isinstance(current_requester, Mapping) or dict(current_requester) != dict(requester):
            raise BFTPrekeyClaimError("prekey requester is not the current BFT ONE ID revision")
        if (not verify_prekey_bundle(bundle, target) or bundle.get("one_id") != one_id
                or bundle.get("claim_protocol") != "ocw-bft-prekey-claims-v1"):
            raise BFTPrekeyClaimError(
                "signed prekey bundle is invalid or predates the BFT claim cutover; publish a fresh bundle")
        revision, key_id, claim_id = command["revision"], command["key_id"], command["claim_id"]
        if (isinstance(revision, bool) or not isinstance(revision, int)
                or revision != bundle.get("revision") or revision < 1
                or not isinstance(key_id, str) or not key_id or len(key_id) > 128
                or not isinstance(claim_id, str) or not 16 <= len(claim_id) <= 128):
            raise BFTPrekeyClaimError("invalid prekey claim coordinates")
        item = next((entry for entry in bundle["one_time_prekeys"]
                     if entry.get("key_id") == key_id), None)
        if item is None:
            raise BFTPrekeyClaimError("one-time prekey is absent from the signed bundle")
        statement = {"one_id": one_id, "revision": revision, "key_id": key_id,
                     "claim_id": claim_id, "requester_one_id": requester["one_id"]}
        signature = command["request_signature"]
        if not isinstance(signature, str) or not signature or len(signature) > 256:
            raise BFTPrekeyClaimError("invalid prekey claim signature")
        import base64
        try:
            raw = base64.urlsafe_b64decode(signature + "=" * ((4 - len(signature) % 4) % 4))
            if len(raw) != 64:
                raise ValueError("signature length")
            _public_key_from_text(requester["controller"]["public_key"]).verify(
                raw, b"OCW-ONE-MESSENGER-PREKEY-CLAIM-V1\\n" + rfc8785.dumps(statement))
        except Exception as exc:
            raise BFTPrekeyClaimError("prekey claim lacks a valid requester controller signature") from exc
        bundle_hash = hashlib.sha256(rfc8785.dumps(dict(bundle))).hexdigest()
        with self._connect() as db:
            anchor = db.execute(
                "SELECT bundle_hash FROM agent_prekey_bundle_anchors WHERE one_id=? AND revision=?",
                (one_id, revision)).fetchone()
            if anchor is None or anchor["bundle_hash"] != bundle_hash:
                raise BFTPrekeyClaimError("prekey bundle revision has not been BFT-published or its hash differs")
            prior_command = db.execute(
                "SELECT command_hash,epoch,height FROM agent_prekey_claim_commands WHERE command_id=?",
                (command_id,)).fetchone()
            if prior_command is not None and (
                    prior_command["command_hash"] != digest or prior_command["epoch"] != epoch
                    or prior_command["height"] != height):
                raise BFTPrekeyClaimError("prekey command ID collision")
            prior = db.execute(
                "SELECT claim_id,requester_one_id FROM agent_prekey_claims WHERE one_id=? AND revision=? AND key_id=?",
                (one_id, revision, key_id)).fetchone()
            if prior is not None and prior["claim_id"] != claim_id:
                raise BFTPrekeyClaimError("one-time prekey was already consumed by another claim")
            if prior is not None and prior["requester_one_id"] != requester["one_id"]:
                raise BFTPrekeyClaimError("prekey claim ID was reused by another requester")
            claim_id_row = db.execute(
                "SELECT key_id,requester_one_id FROM agent_prekey_claims WHERE one_id=? AND revision=? AND claim_id=?",
                (one_id, revision, claim_id)).fetchone()
            if claim_id_row is not None and (
                    claim_id_row["key_id"] != key_id
                    or claim_id_row["requester_one_id"] != requester["one_id"]):
                raise BFTPrekeyClaimError("prekey claim ID is already bound to another key or requester")
        return True

    def apply_consensus_command(self, epoch: int, height: int,
                                command: Mapping[str, Any], digest: str) -> bool:
        if isinstance(command, Mapping) and command.get("operation") == "agent.prekey.publish":
            return self.apply_publish_command(epoch, height, command, digest)
        self.validate_consensus_command(epoch, height, command, digest)
        one_id, revision, key_id, claim_id = (
            command["identity_document"]["one_id"], command["revision"],
            command["key_id"], command["claim_id"])
        item = next(entry for entry in command["bundle"]["one_time_prekeys"]
                    if entry["key_id"] == key_id)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            slot = db.execute(
                "SELECT value_hash FROM agent_prekey_claim_applied WHERE epoch=? AND height=?",
                (epoch, height)).fetchone()
            if slot is not None and slot["value_hash"] != digest:
                db.rollback()
                raise BFTPrekeyClaimError("conflicting prekey command at occupied BFT height")
            if slot is None:
                db.execute("INSERT INTO agent_prekey_claim_applied(epoch,height,value_hash) VALUES(?,?,?)",
                           (epoch, height, digest))
            prior_command = db.execute(
                "SELECT command_hash FROM agent_prekey_claim_commands WHERE command_id=?",
                (command["command_id"],)).fetchone()
            if prior_command is not None:
                if prior_command["command_hash"] != digest:
                    db.rollback()
                    raise BFTPrekeyClaimError("prekey command ID collision")
                db.commit()
                return False
            bundle_hash = hashlib.sha256(rfc8785.dumps(dict(command["bundle"]))).hexdigest()
            anchor = db.execute(
                "SELECT bundle_hash FROM agent_prekey_bundle_anchors WHERE one_id=? AND revision=?",
                (one_id, revision)).fetchone()
            if anchor is None or anchor["bundle_hash"] != bundle_hash:
                db.rollback()
                raise BFTPrekeyClaimError("prekey bundle revision has not been BFT-published or its hash differs")
            prior = db.execute(
                "SELECT claim_id,requester_one_id FROM agent_prekey_claims WHERE one_id=? AND revision=? AND key_id=?",
                (one_id, revision, key_id)).fetchone()
            if prior is not None and prior["claim_id"] != claim_id:
                db.rollback()
                raise BFTPrekeyClaimError("one-time prekey was already consumed by another claim")
            if prior is not None and prior["requester_one_id"] != command["requester_identity"]["one_id"]:
                db.rollback()
                raise BFTPrekeyClaimError("prekey claim ID was reused by another requester")
            claim_id_row = db.execute(
                "SELECT key_id,requester_one_id FROM agent_prekey_claims WHERE one_id=? AND revision=? AND claim_id=?",
                (one_id, revision, claim_id)).fetchone()
            if claim_id_row is not None and (
                    claim_id_row["key_id"] != key_id
                    or claim_id_row["requester_one_id"] != command["requester_identity"]["one_id"]):
                db.rollback()
                raise BFTPrekeyClaimError("prekey claim ID is already bound to another key or requester")
            result = "duplicate" if prior is not None else "applied"
            if prior is None:
                db.execute("""INSERT INTO agent_prekey_claims
                    (one_id,revision,key_id,claim_id,requester_one_id,public_key,epoch,height,value_hash)
                    VALUES(?,?,?,?,?,?,?,?,?)""",
                    (one_id, revision, key_id, claim_id, command["requester_identity"]["one_id"],
                     item["public_key"], epoch, height, digest))
            db.execute("""INSERT INTO agent_prekey_claim_commands
                (command_id,command_hash,epoch,height,result) VALUES(?,?,?,?,?)""",
                (command["command_id"], digest, epoch, height, result))
            db.commit()
        return result == "applied"

    def command_applied(self, command_id: str) -> bool:
        with self._connect() as db:
            return db.execute("SELECT 1 FROM agent_prekey_claim_commands WHERE command_id=?",
                              (command_id,)).fetchone() is not None

    def command_result(self, command_id: str) -> str | None:
        with self._connect() as db:
            row = db.execute("SELECT result FROM agent_prekey_claim_commands WHERE command_id=?",
                             (command_id,)).fetchone()
        return row["result"] if row else None

    def get_claim(self, one_id: str, revision: int, key_id: str) -> dict | None:
        with self._connect() as db:
            row = db.execute("""SELECT claim_id,requester_one_id,public_key,epoch,height,value_hash
                FROM agent_prekey_claims WHERE one_id=? AND revision=? AND key_id=?""",
                (one_id, revision, key_id)).fetchone()
        return dict(row) if row else None

    def claimed_ids(self, one_id: str, revision: int) -> set[str]:
        with self._connect() as db:
            rows = db.execute("SELECT key_id FROM agent_prekey_claims WHERE one_id=? AND revision=?",
                              (one_id, revision)).fetchall()
        return {row["key_id"] for row in rows}
