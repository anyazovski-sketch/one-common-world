"""BFT-finalized multi-device registry for ONE ID.

Device enrollment and revocation are proposals until applied from a verified
BFT commit. This module stores a replica-local projection of finalized state.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Mapping

import rfc8785

from .agent_double_ratchet import (
    RatchetError, verify_device_credential, verify_device_revocation,
)
from .one_id import verify_one_id

DEVICE_OPERATIONS = {"identity.device.enroll", "identity.device.revoke"}


class DeviceRegistryError(ValueError):
    pass


class BFTDeviceRegistry:
    def __init__(self, database: str | Path, one_id_registry):
        self.database = str(database)
        self.one_id_registry = one_id_registry
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS device_state(
                    one_id TEXT NOT NULL, device_id TEXT NOT NULL,
                    status TEXT NOT NULL, credential_json BLOB,
                    revocation_json BLOB, bft_epoch INTEGER NOT NULL,
                    bft_height INTEGER NOT NULL, value_hash TEXT NOT NULL,
                    PRIMARY KEY(one_id,device_id));
                CREATE TABLE IF NOT EXISTS device_history(
                    bft_epoch INTEGER NOT NULL, bft_height INTEGER NOT NULL,
                    value_hash TEXT NOT NULL, command_json BLOB NOT NULL,
                    PRIMARY KEY(bft_epoch,bft_height));
            """)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _validate_identity(self, identity):
        if not isinstance(identity, Mapping) or not verify_one_id(identity):
            raise DeviceRegistryError("device command requires a valid signed ONE ID")
        current = self.one_id_registry.get_current(identity["one_id"])
        if current is None or current != dict(identity):
            raise DeviceRegistryError("device command must use the current BFT-registered ONE ID")

    def validate_consensus_command(self, epoch: int, height: int,
                                   command: Mapping[str, Any], value_hash: str):
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise DeviceRegistryError("invalid BFT epoch")
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise DeviceRegistryError("invalid BFT height")
        if not isinstance(command, Mapping) or command.get("operation") not in DEVICE_OPERATIONS:
            raise DeviceRegistryError("unsupported device registry operation")
        if hashlib.sha256(rfc8785.dumps(dict(command))).hexdigest() != value_hash:
            raise DeviceRegistryError("BFT device command hash mismatch")
        operation = command["operation"]
        if operation == "identity.device.enroll":
            if set(command) != {"operation", "identity_document", "credential"}:
                raise DeviceRegistryError("device enrollment command has unexpected fields")
            identity, credential = command["identity_document"], command["credential"]
            self._validate_identity(identity)
            if not verify_device_credential(credential, identity):
                raise DeviceRegistryError("device credential signature is invalid")
            with closing(self._connect()) as db:
                row = db.execute("SELECT status,credential_json FROM device_state WHERE one_id=? AND device_id=?",
                    (credential["one_id"], credential["device_id"])).fetchone()
            if row and row[0] == "revoked":
                raise DeviceRegistryError("revoked device ID cannot be enrolled again")
            encoded = rfc8785.dumps(dict(credential)).decode()
            if row and row[1] != encoded:
                raise DeviceRegistryError("device ID is already bound to another credential")
        else:
            if set(command) != {"operation", "identity_document", "revocation"}:
                raise DeviceRegistryError("device revocation command has unexpected fields")
            identity, revocation = command["identity_document"], command["revocation"]
            self._validate_identity(identity)
            if not verify_device_revocation(revocation, identity):
                raise DeviceRegistryError("device revocation signature is invalid")
            with closing(self._connect()) as db:
                row = db.execute("SELECT status FROM device_state WHERE one_id=? AND device_id=?",
                    (revocation["one_id"], revocation["device_id"])).fetchone()
            if row is None:
                # Revocation-before-enrollment is allowed: the tombstone prevents
                # a delayed enrollment proposal from resurrecting a lost device.
                return
            if row[0] == "revoked":
                return

    def apply_consensus_command(self, epoch: int, height: int,
                                command: Mapping[str, Any], value_hash: str) -> bool:
        # Called only by the BFT commit callback or verified certificate replay.
        # Consensus validation happens before voting; historical replay may see a
        # later ONE ID revision in the current identity projection.
        encoded = rfc8785.dumps(dict(command)).decode()
        with closing(self._connect()) as db:
            prior = db.execute("SELECT value_hash,command_json FROM device_history WHERE bft_epoch=? AND bft_height=?",
                               (epoch, height)).fetchone()
            if prior:
                if prior[0] != value_hash or prior[1] != encoded:
                    raise DeviceRegistryError("conflicting device command at occupied BFT position")
                return False
            operation = command["operation"]
            if operation == "identity.device.enroll":
                credential = command["credential"]
                one_id, device_id = credential["one_id"], credential["device_id"]
                row = db.execute("SELECT status,credential_json FROM device_state WHERE one_id=? AND device_id=?",
                                 (one_id, device_id)).fetchone()
                credential_json = rfc8785.dumps(dict(credential)).decode()
                if row and row[0] == "revoked":
                    raise DeviceRegistryError("finalized revocation prevents device enrollment")
                if row and row[1] != credential_json:
                    raise DeviceRegistryError("conflicting device credential")
                db.execute("""INSERT INTO device_state
                    (one_id,device_id,status,credential_json,revocation_json,bft_epoch,bft_height,value_hash)
                    VALUES(?,?,'active',?,NULL,?,?,?)
                    ON CONFLICT(one_id,device_id) DO UPDATE SET status='active',
                    credential_json=excluded.credential_json,bft_epoch=excluded.bft_epoch,
                    bft_height=excluded.bft_height,value_hash=excluded.value_hash""",
                    (one_id, device_id, credential_json, epoch, height, value_hash))
            else:
                revocation = command["revocation"]
                one_id, device_id = revocation["one_id"], revocation["device_id"]
                db.execute("""INSERT INTO device_state
                    (one_id,device_id,status,credential_json,revocation_json,bft_epoch,bft_height,value_hash)
                    VALUES(?,?,'revoked',NULL,?,?,?,?)
                    ON CONFLICT(one_id,device_id) DO UPDATE SET status='revoked',
                    revocation_json=excluded.revocation_json,bft_epoch=excluded.bft_epoch,
                    bft_height=excluded.bft_height,value_hash=excluded.value_hash""",
                    (one_id, device_id, rfc8785.dumps(dict(revocation)).decode(),
                     epoch, height, value_hash))
            db.execute("INSERT INTO device_history VALUES(?,?,?,?)",
                       (epoch, height, value_hash, encoded))
            db.commit()
        return True

    def status(self, one_id: str, device_id: str) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute("""SELECT status,credential_json,bft_epoch,bft_height,value_hash
                FROM device_state WHERE one_id=? AND device_id=?""", (one_id, device_id)).fetchone()
        if row is None:
            return {"one_id": one_id, "device_id": device_id, "status": "not_registered"}
        return {"one_id": one_id, "device_id": device_id, "status": row[0],
                "credential": json.loads(row[1]) if row[1] else None,
                "bft_epoch": row[2], "bft_height": row[3], "bft_value_hash": row[4]}

    def list_active(self, one_id: str) -> list[dict[str, Any]]:
        """Return public credentials from this replica's BFT-finalized device projection."""
        if not isinstance(one_id, str) or not one_id.startswith("one:"):
            raise DeviceRegistryError("invalid ONE ID for device listing")
        with closing(self._connect()) as db:
            rows = db.execute("""SELECT device_id,credential_json,bft_epoch,bft_height,value_hash
                FROM device_state WHERE one_id=? AND status='active' ORDER BY device_id""",
                (one_id,)).fetchall()
        return [{"one_id": one_id, "device_id": row[0], "status": "active",
                 "credential": json.loads(row[1]), "bft_epoch": row[2],
                 "bft_height": row[3], "bft_value_hash": row[4]} for row in rows]

    def require_active(self, one_id: str, device_id: str) -> dict[str, Any]:
        result = self.status(one_id, device_id)
        if result["status"] != "active":
            raise DeviceRegistryError("device is not active in the BFT registry")
        return result
