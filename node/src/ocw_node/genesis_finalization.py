"""BFT-finalized, durable ONE Genesis application state."""
from __future__ import annotations

import base64
import json
import sqlite3
from pathlib import Path
from typing import Any, Mapping

import rfc8785

from .bft import value_digest
from .crypto import raw_public_key_bytes
from .genesis_ceremony import GenesisCeremonyError, verify_genesis_ceremony_certificate


class GenesisFinalizationError(ValueError):
    """Genesis proposal or durable finalized state is invalid."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class GenesisFinalizationStore:
    """Immutable local record applied only from a verified BFT commit."""

    def __init__(self, database: str | Path, expected_ceremony_digest: str):
        if (not isinstance(expected_ceremony_digest, str)
                or len(expected_ceremony_digest) != 64
                or any(ch not in "0123456789abcdef" for ch in expected_ceremony_digest)):
            raise GenesisFinalizationError("an independently pinned ceremony digest is required")
        self.database = str(database)
        self.expected_ceremony_digest = expected_ceremony_digest
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS finalized_genesis (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                epoch INTEGER NOT NULL,
                height INTEGER NOT NULL,
                command_digest TEXT NOT NULL UNIQUE,
                genesis_hash TEXT NOT NULL,
                ceremony_digest TEXT NOT NULL,
                command_json BLOB NOT NULL
            )""")

    def validate_command(self, command: Mapping[str, Any], epoch: int,
                         height: int, members) -> dict[str, Any]:
        required = {"operation", "network_id", "genesis_hash",
                    "original_creator_one_id", "ceremony_certificate"}
        if not isinstance(command, Mapping) or set(command) != required:
            raise GenesisFinalizationError("malformed network.genesis command")
        if command["operation"] != "network.genesis" or epoch != members.epoch or height != 0:
            raise GenesisFinalizationError("Genesis must be finalized at epoch-zero height zero")
        try:
            verified = verify_genesis_ceremony_certificate(
                command["ceremony_certificate"], self.expected_ceremony_digest)
        except (GenesisCeremonyError, TypeError, ValueError) as exc:
            raise GenesisFinalizationError("unanimous Genesis ceremony certificate rejected: " + str(exc)) from exc
        genesis = command["ceremony_certificate"]["genesis"]
        if (genesis["genesis_epoch"] != epoch
                or command["network_id"] != verified["network_id"]
                or command["genesis_hash"] != verified["genesis_hash"]
                or command["original_creator_one_id"] != genesis["original_creator_one_id"]):
            raise GenesisFinalizationError("BFT Genesis command differs from its unanimous ceremony")
        expected_validators = {
            validator_id: _b64e(raw_public_key_bytes(public_key))
            for validator_id, public_key in sorted(members.validators.items())
        }
        if command["ceremony_certificate"]["initial_validators"] != expected_validators:
            raise GenesisFinalizationError("ceremony validator keys differ from the locally configured BFT validator set")
        if genesis["validator_fault_tolerance"] != members.fault_tolerance:
            raise GenesisFinalizationError("ceremony fault-tolerance parameter differs from BFT configuration")
        return {
            "network_id": verified["network_id"],
            "genesis_hash": verified["genesis_hash"],
            "original_creator_one_id": genesis["original_creator_one_id"],
            "ceremony_digest": verified["proposal_digest"],
            "command_digest": value_digest(command),
        }

    def apply_finalized(self, epoch: int, height: int, command: Mapping[str, Any],
                        command_digest: str, members) -> bool:
        verified = self.validate_command(command, epoch, height, members)
        if command_digest != verified["command_digest"]:
            raise GenesisFinalizationError("BFT command digest mismatch")
        encoded = rfc8785.dumps(dict(command))
        with sqlite3.connect(self.database, timeout=30) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT epoch,height,command_digest,command_json FROM finalized_genesis WHERE singleton=1"
            ).fetchone()
            if row is not None:
                if (row[0], row[1], row[2], bytes(row[3])) != (
                    epoch, height, command_digest, encoded
                ):
                    raise GenesisFinalizationError("conflicting Genesis already finalized; node must quarantine")
                db.commit()
                return False
            db.execute(
                "INSERT INTO finalized_genesis VALUES(1,?,?,?,?,?,?)",
                (epoch, height, command_digest, verified["genesis_hash"],
                 verified["ceremony_digest"], encoded),
            )
            db.commit()
        return True

    def get_finalized(self) -> dict[str, Any] | None:
        with sqlite3.connect(self.database) as db:
            row = db.execute(
                "SELECT epoch,height,command_digest,genesis_hash,ceremony_digest,command_json "
                "FROM finalized_genesis WHERE singleton=1"
            ).fetchone()
        if row is None:
            return None
        command = json.loads(row[5])
        return {
            "epoch": row[0], "height": row[1], "command_digest": row[2],
            "genesis_hash": row[3], "ceremony_digest": row[4], "command": command,
        }

    @property
    def is_finalized(self) -> bool:
        return self.get_finalized() is not None
