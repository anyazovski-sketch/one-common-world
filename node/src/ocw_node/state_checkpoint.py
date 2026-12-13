"""Quorum-certified ONE ID Registry checkpoints and snapshot verification.

A checkpoint vote is a separate, domain-separated signature. A validator may
sign only after verifying the complete commit-certificate prefix and local
Registry application through the checkpoint height.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature

from .crypto import raw_public_key_bytes
from .one_id import _document_hash, verify_one_id, verify_one_id_transition
from .commit_sync import CommitCertificateError, CommitCertificateStore

CHECKPOINT_DOMAIN = b"OCW-STATE-CHECKPOINT-V1\n"
MAX_CHECKPOINT_PACKAGE_BYTES = 900_000
TABLES = {
    "identities": ("one_id",),
    "transitions": ("one_id", "revision"),
    "consumed_requests": ("request_id",),
    "consensus_applied": ("epoch", "height"),
    "identity_sessions": ("token_hash",),
    "identity_session_nonces": ("one_id", "nonce"),
    "identity_session_commands": ("command_id",),
}


class CheckpointError(ValueError):
    """Invalid checkpoint, snapshot, or validator checkpoint vote."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, TypeError) as exc:
        raise CheckpointError("invalid signature encoding") from exc
    if _b64e(raw) != value:
        raise CheckpointError("non-canonical signature encoding")
    return raw


def _merkle_root(snapshot: Mapping[str, Any]) -> str:
    leaves: list[bytes] = []
    for table in sorted(TABLES):
        for row in snapshot["tables"][table]:
            leaf = hashlib.sha256(
                b"OCW-SNAPSHOT-LEAF-V1\n" + table.encode() + b"\n" + rfc8785.dumps(row)
            ).digest()
            leaves.append(leaf)
    if not leaves:
        return hashlib.sha256(b"OCW-SNAPSHOT-EMPTY-V1\n").hexdigest()
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [
            hashlib.sha256(b"OCW-SNAPSHOT-NODE-V1\n" + leaves[i] + leaves[i + 1]).digest()
            for i in range(0, len(leaves), 2)
        ]
    return leaves[0].hex()


def export_snapshot(registry, epoch: int, height: int) -> dict[str, Any]:
    if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in (epoch, height)):
        raise CheckpointError("epoch and height must be non-negative integers")
    tables: dict[str, list[list[Any]]] = {}
    with registry._connect() as db:
        for table, order in TABLES.items():
            columns = [row["name"] for row in db.execute(f"PRAGMA table_info({table})")]
            order_sql = ",".join(order)
            rows = db.execute(f"SELECT * FROM {table} ORDER BY {order_sql}").fetchall()
            # These timestamps are local audit metadata, not consensus state.
            # Normalize them so honest replicas derive the same state root.
            volatile = {"applied_at", "consumed_at"}
            tables[table] = [[
                "1970-01-01T00:00:00Z" if column in volatile else row[column]
                for column in columns
            ] for row in rows]
    # The snapshot is a prefix state: no consensus ledger row may be beyond its anchor.
    for row in tables["consensus_applied"]:
        if row[0] == epoch and row[1] > height:
            raise CheckpointError("Registry contains consensus state beyond requested checkpoint")
    snapshot = {
        "protocol": "ocw-state-snapshot",
        "protocol_version": "0.2.0",
        "epoch": epoch,
        "height": height,
        "tables": tables,
    }
    snapshot["state_root"] = _merkle_root(snapshot)
    return snapshot


def _validator_set_hash(members) -> str:
    material = {
        validator_id: _b64e(raw_public_key_bytes(public_key))
        for validator_id, public_key in sorted(members.validators.items())
    }
    return hashlib.sha256(b"OCW-VALIDATOR-SET-V1\\n" + rfc8785.dumps({
        "epoch": members.epoch, "validators": material
    })).hexdigest()


def _validate_snapshot_contents(snapshot: Mapping[str, Any]) -> None:
    tables = snapshot["tables"]
    identities: dict[str, tuple[int, str, dict[str, Any]]] = {}
    histories: dict[str, list[tuple[int, str, dict[str, Any], str | None]]] = {}
    for row in tables["transitions"]:
        if not isinstance(row, list) or len(row) != 5:
            raise CheckpointError("invalid transition row")
        one_id, revision, digest, document_json, request_id = row
        try:
            document = json.loads(document_json)
        except (TypeError, ValueError) as exc:
            raise CheckpointError("invalid transition document JSON") from exc
        if (not verify_one_id(document) or document.get("one_id") != one_id
                or document.get("revision") != revision or _document_hash(document) != digest):
            raise CheckpointError("transition document or hash is invalid")
        transition = document.get("transition", {})
        if request_id is not None and transition.get("nonce") != request_id:
            raise CheckpointError("transition recovery request binding is invalid")
        histories.setdefault(one_id, []).append((revision, digest, document, request_id))
    for one_id, history in histories.items():
        history.sort(key=lambda item: item[0])
        previous = None
        for expected_revision, (revision, _digest, document, _request_id) in enumerate(history, 1):
            if revision != expected_revision:
                raise CheckpointError("ONE ID transition history has a revision gap")
            if previous is None:
                if revision != 1:
                    raise CheckpointError("ONE ID history does not start at genesis")
            elif not verify_one_id_transition(previous, document):
                raise CheckpointError("ONE ID transition chain is invalid")
            previous = document
        identities[one_id] = (history[-1][0], history[-1][1], history[-1][2])
    for row in tables["identities"]:
        if not isinstance(row, list) or len(row) != 5:
            raise CheckpointError("invalid identity row")
        one_id, revision, digest, document_json, _status = row
        try:
            document = json.loads(document_json)
        except (TypeError, ValueError) as exc:
            raise CheckpointError("invalid current identity JSON") from exc
        if (not verify_one_id(document) or document.get("one_id") != one_id
                or document.get("revision") != revision or _document_hash(document) != digest):
            raise CheckpointError("current ONE ID document or hash is invalid")
        head = identities.get(one_id)
        if head is None or head[0] != revision or head[1] != digest:
            raise CheckpointError("current ONE ID does not match transition history")
    if set(identities) != {row[0] for row in tables["identities"]}:
        raise CheckpointError("snapshot contains orphaned transition histories")
    consumed = {row[0]: (row[1], row[2]) for row in tables["consumed_requests"]}
    transition_requests = {
        request_id: one_id
        for one_id, history in histories.items()
        for _revision, _digest, _document, request_id in history
        if request_id is not None
    }
    if any(transition_requests.get(request_id) != one_id for request_id, (one_id, _hash) in consumed.items()):
        raise CheckpointError("snapshot contains an unbound consumed recovery request")
    consensus_rows = {(row[0], row[1]): row[2] for row in tables["consensus_applied"]}
    session_commands = {}
    for row in tables["identity_session_commands"]:
        if (not isinstance(row, list) or len(row) != 5
                or not isinstance(row[0], str) or not 20 <= len(row[0]) <= 128
                or not isinstance(row[1], str) or len(row[1]) != 64
                or not isinstance(row[2], int) or isinstance(row[2], bool) or row[2] < 0
                or not isinstance(row[3], int) or isinstance(row[3], bool) or row[3] < 0
                or row[4] not in {"applied", "rejected_replay"}):
            raise CheckpointError("invalid identity session command row")
        try:
            bytes.fromhex(row[1])
        except ValueError as exc:
            raise CheckpointError("invalid identity session command hash") from exc
        position = (row[2], row[3])
        if position in session_commands or consensus_rows.get(position) != row[1]:
            raise CheckpointError("identity session command is not anchored in the consensus ledger")
        session_commands[position] = row
    for row in tables["identity_sessions"]:
        if (not isinstance(row, list) or len(row) != 6
                or not isinstance(row[0], str) or len(row[0]) != 64
                or row[1] not in identities or not isinstance(row[2], int)
                or isinstance(row[2], bool) or row[2] < 0
                or row[3] not in (0, 1) or isinstance(row[3], bool)
                or not isinstance(row[4], int) or isinstance(row[4], bool) or row[4] < 0
                or not isinstance(row[5], int) or isinstance(row[5], bool) or row[5] < 0):
            raise CheckpointError("invalid identity session snapshot row")
        try:
            bytes.fromhex(row[0])
        except ValueError as exc:
            raise CheckpointError("invalid identity session token hash") from exc
        command = session_commands.get((row[4], row[5]))
        if command is None or command[4] != "applied":
            raise CheckpointError("identity session is not anchored to an applied BFT command")
    for row in tables["identity_session_nonces"]:
        if (not isinstance(row, list) or len(row) != 5
                or row[0] not in identities or not isinstance(row[1], str)
                or not 16 <= len(row[1]) <= 128 or not isinstance(row[2], int)
                or isinstance(row[2], bool) or row[2] < 0
                or not isinstance(row[3], int) or isinstance(row[3], bool) or row[3] < 0
                or not isinstance(row[4], int) or isinstance(row[4], bool) or row[4] < 0):
            raise CheckpointError("invalid identity session nonce snapshot row")
        command = session_commands.get((row[3], row[4]))
        if command is None or command[4] != "applied":
            raise CheckpointError("identity session nonce is not anchored to an applied BFT command")
    epoch_rows = sorted(row[1] for row in tables["consensus_applied"] if row[0] == snapshot["epoch"])
    if epoch_rows != list(range(snapshot["height"] + 1)):
        raise CheckpointError("snapshot consensus ledger is not contiguous through checkpoint height")


def _checkpoint_statement(epoch: int, height: int, state_root: str,
                          validator_set_hash: str, validator_id: str) -> dict[str, Any]:
    if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in (epoch, height)):
        raise CheckpointError("invalid checkpoint epoch or height")
    if not isinstance(state_root, str) or len(state_root) != 64:
        raise CheckpointError("invalid state root")
    try:
        raw = bytes.fromhex(state_root)
    except ValueError as exc:
        raise CheckpointError("invalid state root") from exc
    if len(raw) != 32 or state_root != state_root.lower():
        raise CheckpointError("invalid state root")
    if not isinstance(validator_set_hash, str) or len(validator_set_hash) != 64:
        raise CheckpointError("invalid validator set hash")
    if not isinstance(validator_id, str) or not validator_id:
        raise CheckpointError("invalid validator id")
    return {
        "protocol": "ocw-state-checkpoint",
        "protocol_version": "0.2.0",
        "epoch": epoch,
        "height": height,
        "state_root": state_root,
        "validator_set_hash": validator_set_hash,
        "validator_id": validator_id,
    }


class StateCheckpointManager:
    def __init__(self, database: str | Path, engine, registry,
                 certificate_store: CommitCertificateStore, validator_set_resolver=None):
        self.database = str(database)
        self.engine = engine
        self.registry = registry
        self.certificate_store = certificate_store
        self.validator_set_resolver = validator_set_resolver
        self.admission_gate = None
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS checkpoint_votes (
                epoch INTEGER NOT NULL, height INTEGER NOT NULL, state_root TEXT NOT NULL,
                vote_json BLOB NOT NULL, PRIMARY KEY(epoch,height))""")
            db.execute("""CREATE TABLE IF NOT EXISTS checkpoint_certificates (
                epoch INTEGER NOT NULL, height INTEGER NOT NULL, state_root TEXT NOT NULL,
                certificate_json BLOB NOT NULL, PRIMARY KEY(epoch,height))""")

    def members_for_epoch(self, epoch: int):
        if epoch == self.engine.members.epoch:
            return self.engine.members
        if self.validator_set_resolver is None:
            raise CheckpointError("historical validator-set resolver is not configured")
        try:
            members = self.validator_set_resolver(epoch)
        except Exception as exc:
            raise CheckpointError("cannot resolve checkpoint validator epoch: " + str(exc)) from exc
        if members.epoch != epoch:
            raise CheckpointError("validator-set resolver returned the wrong epoch")
        return members

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    def _verify_prefix(self, height: int) -> dict[str, Any]:
        epoch = self.engine.members.epoch
        start = 0
        with self._connect() as db:
            anchor = db.execute(
                "SELECT height,state_root,certificate_json FROM checkpoint_certificates "
                "WHERE epoch=? AND height<? ORDER BY height DESC LIMIT 1",
                (epoch, height)).fetchone()
        if anchor is not None:
            anchored = json.loads(anchor["certificate_json"])
            self.verify_certificate(anchored)
            if anchored["state_root"] != anchor["state_root"]:
                raise CheckpointError("stored checkpoint anchor is inconsistent")
            start = anchor["height"] + 1
        expected = start
        last_certificate = None
        verified_hashes: dict[int, str] = {}
        # Verify every post-anchor commit certificate in bounded batches.
        while expected <= height:
            batch = self.certificate_store.export_range(expected, min(100, height - expected + 1))
            if not batch:
                raise CheckpointError(f"missing commit certificate at height {expected}")
            for cert in batch:
                if cert["height"] != expected:
                    raise CheckpointError(f"non-contiguous commit history at height {expected}")
                self.certificate_store.verify(cert)
                verified_hashes[expected] = cert["value_hash"]
                last_certificate = cert
                expected += 1
        if last_certificate is None:
            last_batch = self.certificate_store.export_range(height, 1)
            if not last_batch:
                raise CheckpointError("checkpoint height has no commit certificate")
            last_certificate = last_batch[0]
        with self.registry._connect() as db:
            rows = db.execute(
                "SELECT height,value_hash FROM consensus_applied WHERE epoch=? AND height<=? ORDER BY height",
                (epoch, height)).fetchall()
        if len(rows) != height + 1 or any(row["height"] != i for i, row in enumerate(rows)):
            raise CheckpointError("Registry does not contain a complete consensus-applied prefix")
        for row in rows:
            expected_hash = verified_hashes.get(row["height"])
            if expected_hash is not None and row["value_hash"] != expected_hash:
                raise CheckpointError("Registry ledger hash differs from its verified commit certificate")
        return last_certificate

    def create_vote(self, height: int) -> dict[str, Any]:
        if not getattr(self.engine, "is_validator", True):
            raise CheckpointError("observer nodes cannot sign validator checkpoint votes")
        if self.admission_gate is not None:
            self.admission_gate()
        last_certificate = self._verify_prefix(height)
        snapshot = export_snapshot(self.registry, self.engine.members.epoch, height)
        statement = _checkpoint_statement(self.engine.members.epoch, height,
                                          snapshot["state_root"], _validator_set_hash(self.engine.members),
                                          self.engine.validator_id)
        encoded = rfc8785.dumps(statement)
        signature = self.engine.private_key.sign(CHECKPOINT_DOMAIN + encoded)
        vote = {**statement, "signature": _b64e(signature)}
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state_root,vote_json FROM checkpoint_votes WHERE epoch=? AND height=?",
                             (statement["epoch"], height)).fetchone()
            if row:
                if row["state_root"] != statement["state_root"]:
                    raise CheckpointError("persistent checkpoint lock prevents signing another state root")
                db.commit()
                return json.loads(row["vote_json"])
            db.execute("INSERT INTO checkpoint_votes VALUES(?,?,?,?)",
                       (statement["epoch"], height, statement["state_root"], rfc8785.dumps(vote)))
            db.commit()
        return vote

    def verify_certificate(self, certificate: Mapping[str, Any]) -> bool:
        required = {"protocol", "protocol_version", "epoch", "height", "state_root",
                    "validator_set_hash", "votes"}
        if not isinstance(certificate, Mapping) or set(certificate) != required:
            raise CheckpointError("malformed checkpoint certificate")
        if certificate["protocol"] != "ocw-state-checkpoint" or certificate["protocol_version"] != "0.2.0":
            raise CheckpointError("unsupported checkpoint certificate")
        epoch, height, root = certificate["epoch"], certificate["height"], certificate["state_root"]
        members = self.members_for_epoch(epoch)
        expected_members_hash = _validator_set_hash(members)
        if certificate["validator_set_hash"] != expected_members_hash:
            raise CheckpointError("checkpoint validator-set hash mismatch")
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise CheckpointError("invalid checkpoint height")
        if not isinstance(certificate["votes"], list) or len(certificate["votes"]) < members.quorum_size:
            raise CheckpointError("checkpoint certificate is below quorum")
        signers = set()
        for vote in certificate["votes"]:
            fields = {"protocol", "protocol_version", "epoch", "height", "state_root",
                      "validator_set_hash", "validator_id", "signature"}
            if not isinstance(vote, Mapping) or set(vote) != fields:
                raise CheckpointError("malformed checkpoint vote")
            statement = _checkpoint_statement(vote["epoch"], vote["height"], vote["state_root"],
                                               vote["validator_set_hash"], vote["validator_id"])
            if (vote["protocol"] != "ocw-state-checkpoint" or vote["protocol_version"] != "0.2.0"
                    or vote["epoch"] != epoch or vote["height"] != height or vote["state_root"] != root
                    or vote["validator_set_hash"] != expected_members_hash):
                raise CheckpointError("checkpoint vote does not match certificate statement")
            signer = vote["validator_id"]
            if signer in signers:
                raise CheckpointError("duplicate checkpoint signer")
            public_key = members.validators.get(signer)
            if public_key is None:
                raise CheckpointError("checkpoint signer is not an active validator")
            signature = _b64d(vote["signature"])
            if len(signature) != 64:
                raise CheckpointError("invalid checkpoint signature length")
            try:
                public_key.verify(signature, CHECKPOINT_DOMAIN + rfc8785.dumps(statement))
            except InvalidSignature as exc:
                raise CheckpointError("invalid checkpoint signature") from exc
            signers.add(signer)
        if len(signers) < members.quorum_size:
            raise CheckpointError("checkpoint certificate is below distinct-validator quorum")
        return True

    def assemble_certificate(self, votes: list[Mapping[str, Any]]) -> dict[str, Any]:
        if not votes:
            raise CheckpointError("checkpoint votes are required")
        first = votes[0]
        certificate = {
            "protocol": "ocw-state-checkpoint",
            "protocol_version": "0.2.0",
            "epoch": first["epoch"],
            "height": first["height"],
            "state_root": first["state_root"],
            "validator_set_hash": first["validator_set_hash"],
            "votes": [dict(vote) for vote in votes],
        }
        self.verify_certificate(certificate)
        return certificate

    def create_package(self, certificate: Mapping[str, Any]) -> dict[str, Any]:
        self.verify_certificate(certificate)
        snapshot = export_snapshot(self.registry, certificate["epoch"], certificate["height"])
        if snapshot["state_root"] != certificate["state_root"]:
            raise CheckpointError("local Registry does not match checkpoint certificate")
        last = self.certificate_store.export_range(certificate["height"], 1)
        if not last or last[0]["height"] != certificate["height"]:
            raise CheckpointError("checkpoint's final commit certificate is unavailable")
        package = {"certificate": dict(certificate), "snapshot": snapshot,
                   "last_commit_certificate": last[0]}
        if len(rfc8785.dumps(package)) > MAX_CHECKPOINT_PACKAGE_BYTES:
            raise CheckpointError("snapshot exceeds the current P2P package limit; chunked transfer is not yet implemented")
        with self._connect() as db:
            encoded = rfc8785.dumps(dict(certificate))
            row = db.execute("SELECT state_root FROM checkpoint_certificates WHERE epoch=? AND height=?",
                             (certificate["epoch"], certificate["height"])).fetchone()
            if row and row["state_root"] != certificate["state_root"]:
                raise CheckpointError("conflicting checkpoint already stored")
            db.execute("INSERT OR REPLACE INTO checkpoint_certificates VALUES(?,?,?,?)",
                       (certificate["epoch"], certificate["height"], certificate["state_root"], encoded))
        return package

    def get_package(self, epoch: int, height: int) -> dict[str, Any]:
        with self._connect() as db:
            row = db.execute("SELECT certificate_json FROM checkpoint_certificates WHERE epoch=? AND height=?",
                             (epoch, height)).fetchone()
        if row is None:
            raise CheckpointError("checkpoint certificate is not available")
        return self.create_package(json.loads(row["certificate_json"]))

    def import_package(self, package: Mapping[str, Any]) -> bool:
        if not isinstance(package, Mapping) or set(package) != {
            "certificate", "snapshot", "last_commit_certificate"
        }:
            raise CheckpointError("malformed checkpoint package")
        if len(rfc8785.dumps(dict(package))) > MAX_CHECKPOINT_PACKAGE_BYTES:
            raise CheckpointError("checkpoint package exceeds the current transfer limit")
        certificate, snapshot, last = package["certificate"], package["snapshot"], package["last_commit_certificate"]
        self.verify_certificate(certificate)
        if not isinstance(snapshot, Mapping) or set(snapshot) != {
            "protocol", "protocol_version", "epoch", "height", "tables", "state_root"
        }:
            raise CheckpointError("malformed state snapshot")
        if (snapshot["protocol"] != "ocw-state-snapshot" or snapshot["protocol_version"] != "0.2.0"
                or snapshot["epoch"] != certificate["epoch"] or snapshot["height"] != certificate["height"]
                or snapshot["state_root"] != certificate["state_root"]):
            raise CheckpointError("snapshot does not match certified checkpoint")
        if set(snapshot["tables"]) != set(TABLES):
            raise CheckpointError("snapshot table set mismatch")
        if any(not isinstance(snapshot["tables"][table], list) for table in TABLES):
            raise CheckpointError("snapshot table rows must be arrays")
        if _merkle_root(snapshot) != certificate["state_root"]:
            raise CheckpointError("snapshot Merkle root mismatch")
        _validate_snapshot_contents(snapshot)
        self.certificate_store.verify(last)
        if last["height"] != certificate["height"] or last["epoch"] != certificate["epoch"]:
            raise CheckpointError("last commit certificate does not anchor this checkpoint")
        with sqlite3.connect(self.engine.database) as bft_db:
            occupied_bft = sum(bft_db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                               for table in ("bft_state", "bft_messages", "bft_locks", "consensus_votes"))
        if occupied_bft:
            raise CheckpointError("snapshot bootstrap requires a fresh BFT engine with no prior votes or state")
        ledger_row = next((row for row in snapshot["tables"]["consensus_applied"]
                           if row[0] == certificate["epoch"] and row[1] == certificate["height"]), None)
        if ledger_row is None or ledger_row[2] != last["value_hash"]:
            raise CheckpointError("snapshot consensus ledger does not match final commit certificate")
        with self.registry._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            occupied = sum(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in TABLES)
            if occupied:
                db.rollback()
                raise CheckpointError("snapshot import requires an empty Registry")
            for table, order in TABLES.items():
                columns = [row["name"] for row in db.execute(f"PRAGMA table_info({table})")]
                expected_columns = len(columns)
                for row in snapshot["tables"][table]:
                    if not isinstance(row, list) or len(row) != expected_columns:
                        raise CheckpointError("snapshot row shape mismatch for " + table)
                    placeholders = ",".join("?" for _ in columns)
                    db.execute(f"INSERT INTO {table} VALUES({placeholders})", row)
            db.commit()
        self.certificate_store.store(last)
        with self._connect() as db:
            db.execute("INSERT OR REPLACE INTO checkpoint_certificates VALUES(?,?,?,?)",
                       (certificate["epoch"], certificate["height"], certificate["state_root"],
                        rfc8785.dumps(dict(certificate))))
        self.engine._save_state(
            certificate["height"], view=last["view"], prepared_view=last["view"],
            prepared_hash=last["value_hash"], prepared_value=last["value"],
            committed_hash=last["value_hash"], committed_value=last["value"])
        self.certificate_store.set_checkpoint_anchor(certificate["epoch"], certificate["height"],
                                                     certificate["state_root"])
        return True
