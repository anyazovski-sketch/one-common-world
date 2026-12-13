"""Durable BFT commit certificates and verified ONE ID anti-entropy.

Certificates are evidence, not trust assertions: every imported PREPARE/COMMIT
vote is checked against the locally pinned validator set before Registry apply.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Mapping

import rfc8785

from .bft import BFTError, value_digest, verify_inner_qc


class CommitCertificateError(ValueError):
    """Invalid, incomplete, or conflicting commit certificate."""


def verify_commit_certificate_for_members(certificate: Mapping[str, Any], members) -> bool:
    """Verify a commit certificate against an explicitly supplied historical epoch set."""
    required = {"protocol", "protocol_version", "epoch", "height", "view",
                "value_hash", "value", "prepare_qc", "commit_qc"}
    if not isinstance(certificate, Mapping) or set(certificate) != required:
        raise CommitCertificateError("malformed commit certificate")
    if certificate["protocol"] != "ocw-commit-certificate" or certificate["protocol_version"] != "0.1.0":
        raise CommitCertificateError("unsupported commit certificate version")
    for field in ("epoch", "height", "view"):
        value = certificate[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise CommitCertificateError("invalid " + field)
    if certificate["epoch"] != members.epoch:
        raise CommitCertificateError("commit certificate belongs to another epoch")
    digest = value_digest(certificate["value"])
    if digest != certificate["value_hash"]:
        raise CommitCertificateError("commit certificate command hash mismatch")
    try:
        verify_inner_qc(certificate["prepare_qc"], members, certificate["height"],
                        certificate["view"], "PREPARE", digest)
        verify_inner_qc(certificate["commit_qc"], members, certificate["height"],
                        certificate["view"], "COMMIT", digest)
    except (BFTError, TypeError, KeyError) as exc:
        raise CommitCertificateError("invalid historical quorum proof: " + str(exc)) from exc
    return True


class CommitCertificateStore:
    """Persistent certificate archive bound to one configured BFT validator epoch."""

    def __init__(self, database: str | Path, engine, registry=None, command_handler=None):
        self.database = str(database)
        self.engine = engine
        self.registry = registry
        self.command_handler = command_handler
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS commit_certificates (
                epoch INTEGER NOT NULL, height INTEGER NOT NULL, value_hash TEXT NOT NULL,
                certificate_json BLOB NOT NULL,
                PRIMARY KEY(epoch,height))""")
            db.execute("""CREATE TABLE IF NOT EXISTS sync_quarantine (
                epoch INTEGER NOT NULL, height INTEGER NOT NULL, received_hash TEXT NOT NULL,
                existing_hash TEXT NOT NULL, reason TEXT NOT NULL, recorded_at TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS checkpoint_anchors (
                epoch INTEGER PRIMARY KEY, height INTEGER NOT NULL, state_root TEXT NOT NULL
            )""")

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    def build_local(self, height: int) -> dict[str, Any]:
        if not getattr(self.engine, "is_validator", True):
            raise CommitCertificateError("observer nodes cannot construct local validator commit certificates")
        state = self.engine._state(height)
        if state["committed_hash"] is None or state["committed_value"] is None:
            raise CommitCertificateError("height is not locally committed")
        view = state["prepared_view"]
        if view is None:
            raise CommitCertificateError("committed height has no durable prepared view")
        prepare_messages = self.engine._messages(height, view, "PREPARE")
        commit_messages = self.engine._messages(height, view, "COMMIT")
        prepare_qc = [m["payload"]["vote"] for m in prepare_messages
                      if m["payload"].get("value_hash") == state["committed_hash"]]
        commit_qc = [m["payload"]["vote"] for m in commit_messages
                     if m["payload"].get("value_hash") == state["committed_hash"]]
        verify_inner_qc(prepare_qc, self.engine.members, height, view,
                        "PREPARE", state["committed_hash"])
        verify_inner_qc(commit_qc, self.engine.members, height, view,
                        "COMMIT", state["committed_hash"])
        return {
            "protocol": "ocw-commit-certificate",
            "protocol_version": "0.1.0",
            "epoch": self.engine.members.epoch,
            "height": height,
            "view": view,
            "value_hash": state["committed_hash"],
            "value": state["committed_value"],
            "prepare_qc": prepare_qc,
            "commit_qc": commit_qc,
        }

    def verify(self, certificate: Mapping[str, Any]) -> bool:
        required = {"protocol", "protocol_version", "epoch", "height", "view",
                    "value_hash", "value", "prepare_qc", "commit_qc"}
        if not isinstance(certificate, Mapping) or set(certificate) != required:
            raise CommitCertificateError("malformed commit certificate")
        if certificate["protocol"] != "ocw-commit-certificate" or certificate["protocol_version"] != "0.1.0":
            raise CommitCertificateError("unsupported commit certificate version")
        for field in ("epoch", "height", "view"):
            value = certificate[field]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise CommitCertificateError("invalid " + field)
        if certificate["epoch"] != self.engine.members.epoch:
            raise CommitCertificateError("certificate belongs to an unconfigured validator epoch")
        digest = value_digest(certificate["value"])
        if digest != certificate["value_hash"]:
            raise CommitCertificateError("certificate command hash mismatch")
        try:
            verify_inner_qc(certificate["prepare_qc"], self.engine.members,
                            certificate["height"], certificate["view"], "PREPARE", digest)
            verify_inner_qc(certificate["commit_qc"], self.engine.members,
                            certificate["height"], certificate["view"], "COMMIT", digest)
        except (BFTError, TypeError, KeyError) as exc:
            raise CommitCertificateError("invalid quorum proof: " + str(exc)) from exc
        return True

    def store(self, certificate: Mapping[str, Any]) -> bool:
        self.verify(certificate)
        epoch, height, digest = certificate["epoch"], certificate["height"], certificate["value_hash"]
        encoded = rfc8785.dumps(dict(certificate))
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT value_hash,certificate_json FROM commit_certificates WHERE epoch=? AND height=?",
                             (epoch, height)).fetchone()
            if row:
                if row["value_hash"] != digest:
                    db.execute("INSERT INTO sync_quarantine VALUES(?,?,?,?,?,datetime('now'))",
                               (epoch, height, digest, row["value_hash"], "conflicting certified value"))
                    db.commit()
                    raise CommitCertificateError("conflicting certified commits; node quarantined this height")
                if bytes(row["certificate_json"]) != encoded:
                    # Different quorum subsets may certify the same value. Keep the
                    # first canonical certificate; both independently verify.
                    db.commit()
                    return False
                db.commit()
                return False
            db.execute("INSERT INTO commit_certificates VALUES(?,?,?,?)",
                       (epoch, height, digest, encoded))
            db.commit()
            return True

    def export_range(self, start_height: int, limit: int = 100) -> list[dict[str, Any]]:
        if isinstance(start_height, bool) or not isinstance(start_height, int) or start_height < 0:
            raise CommitCertificateError("invalid start height")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise CommitCertificateError("sync limit must be between 1 and 100")
        with self._connect() as db:
            rows = db.execute(
                "SELECT height FROM commit_certificates WHERE epoch=? AND height>=? ORDER BY height LIMIT ?",
                (self.engine.members.epoch, start_height, limit)).fetchall()
        certificates = []
        for row in rows:
            height = row["height"]
            if not getattr(self.engine, "is_validator", True):
                with self._connect() as db:
                    stored = db.execute("SELECT certificate_json FROM commit_certificates WHERE epoch=? AND height=?",
                                         (self.engine.members.epoch, height)).fetchone()
                if stored is None:
                    raise CommitCertificateError("observer archive is missing a requested commit certificate")
                certificate = json.loads(stored["certificate_json"])
            else:
                try:
                    certificate = self.build_local(height)
                except CommitCertificateError:
                    with self._connect() as db:
                        stored = db.execute("SELECT certificate_json FROM commit_certificates WHERE epoch=? AND height=?",
                                             (self.engine.members.epoch, height)).fetchone()
                    if stored is None:
                        raise
                    certificate = json.loads(stored["certificate_json"])
            self.verify(certificate)
            certificates.append(certificate)
        return certificates

    def epoch_tip_height(self, epoch: int) -> int:
        """Return the highest archived height for an epoch, or -1 when absent."""
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise CommitCertificateError("invalid epoch")
        with self._connect() as db:
            row = db.execute(
                "SELECT MAX(height) AS h FROM commit_certificates WHERE epoch=?",
                (epoch,)).fetchone()
        return -1 if row["h"] is None else row["h"]

    def export_epoch_range(self, epoch: int, start_height: int, limit: int,
                           validator_set) -> list[dict[str, Any]]:
        """Export a bounded historical epoch range after verifying every certificate."""
        for field, value in (("epoch", epoch), ("start_height", start_height)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise CommitCertificateError("invalid " + field)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise CommitCertificateError("sync limit must be between 1 and 100")
        if validator_set.epoch != epoch:
            raise CommitCertificateError("historical ValidatorSet epoch mismatch")
        with self._connect() as db:
            rows = db.execute(
                "SELECT height,certificate_json FROM commit_certificates "
                "WHERE epoch=? AND height>=? ORDER BY height LIMIT ?",
                (epoch, start_height, limit)).fetchall()
        certificates = []
        expected = start_height
        for row in rows:
            if row["height"] != expected:
                raise CommitCertificateError("local certificate archive has a history gap")
            certificate = json.loads(row["certificate_json"])
            verify_commit_certificate_for_members(certificate, validator_set)
            certificates.append(certificate)
            expected += 1
        return certificates

    def store_historical(self, certificate: Mapping[str, Any], validator_set) -> bool:
        """Archive a verified certificate from a non-active epoch without applying it."""
        try:
            verify_commit_certificate_for_members(certificate, validator_set)
        except Exception as exc:
            raise CommitCertificateError("historical certificate rejected: " + str(exc)) from exc
        epoch, height, digest = certificate["epoch"], certificate["height"], certificate["value_hash"]
        encoded = rfc8785.dumps(dict(certificate))
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT value_hash,certificate_json FROM commit_certificates WHERE epoch=? AND height=?",
                (epoch, height)).fetchone()
            if row:
                if row["value_hash"] != digest:
                    db.execute("INSERT INTO sync_quarantine VALUES(?,?,?,?,?,datetime('now'))",
                               (epoch, height, digest, row["value_hash"], "conflicting historical certified value"))
                    db.commit()
                    raise CommitCertificateError("conflicting historical certified commits")
                db.commit()
                return False
            db.execute("INSERT INTO commit_certificates VALUES(?,?,?,?)",
                       (epoch, height, digest, encoded))
            db.commit()
        return True

    def import_and_apply(self, certificate: Mapping[str, Any]) -> bool:
        """Verify and archive first; only then apply the certified command locally."""
        self.verify(certificate)
        self.store(certificate)
        if self.registry is None:
            return False
        # A node may import only the next missing height once it has an anchor.
        with self._connect() as db:
            prior = db.execute(
                "SELECT MAX(height) AS h FROM commit_certificates WHERE epoch=? AND height<?",
                (certificate["epoch"], certificate["height"])).fetchone()["h"]
        if prior is not None and certificate["height"] != prior + 1:
            raise CommitCertificateError("missing certified height before this command")
        applied = False
        operation = certificate["value"].get("operation")
        if operation in {"governance.proposal.submit", "governance.ballot.submit", "governance.lifecycle.transition", "governance.decision", "governance.ruleset.activate", "treasury.ledger_event", "network.genesis", "identity.session.create", "identity.session.revoke", "identity.session.nonce.consume", "agent.identity.admit", "agent.identity.revoke", "network.node.admit", "identity.device.enroll", "identity.device.revoke"}:
            if self.command_handler is None:
                raise CommitCertificateError("governance application certificate has no application handler")
            try:
                applied = self.command_handler(
                    certificate["epoch"], certificate["height"],
                    certificate["value"], certificate["value_hash"])
            except Exception as exc:
                raise CommitCertificateError("finalized governance application command could not be applied: " + str(exc)) from exc
        elif operation not in {"validator.epoch_transition", "treasury.snapshot.checkpoint", "network.genesis", "network.mainnet.activated"}:
            try:
                applied = self.registry.apply_consensus_command(
                    certificate["epoch"], certificate["height"], certificate["value"],
                    certificate["value_hash"], historical_replay=True)
            except TypeError:
                applied = self.registry.apply_consensus_command(
                    certificate["epoch"], certificate["height"], certificate["value"],
                    certificate["value_hash"])
        elif callable(getattr(self.registry, "record_consensus_application", None)):
            self.registry.record_consensus_application(
                certificate["epoch"], certificate["height"], certificate["value_hash"])
            applied = False
        self.engine._save_state(
            certificate["height"], view=certificate["view"],
            prepared_view=certificate["view"], prepared_hash=certificate["value_hash"],
            prepared_value=certificate["value"], committed_hash=certificate["value_hash"],
            committed_value=certificate["value"])
        return applied

    def recover_after_restart(self) -> int:
        """Reconcile the certificate archive, BFT log, and Registry after a crash."""
        recovered = 0
        with self._connect() as db:
            archived = db.execute(
                "SELECT height,certificate_json FROM commit_certificates WHERE epoch=? ORDER BY height",
                (self.engine.members.epoch,)).fetchall()
        archived_heights = {row["height"] for row in archived}
        for row in archived:
            certificate = json.loads(row["certificate_json"])
            if self.import_and_apply(certificate):
                recovered += 1

        # Only a validator has a signed PREPARE/COMMIT inbox from which a local
        # certificate can be reconstructed after a crash. Observers rely solely
        # on the independently verified certificate archive.
        if not getattr(self.engine, "is_validator", True):
            return recovered
        with sqlite3.connect(self.engine.database) as db:
            heights = [row[0] for row in db.execute(
                "SELECT height FROM bft_state WHERE epoch=? AND committed_hash IS NOT NULL ORDER BY height",
                (self.engine.members.epoch,)).fetchall()]
        for height in heights:
            # Imported certificates already contain independently verified quorum
            # evidence. An observer/rejoining validator need not possess the
            # original peer-to-peer PREPARE/COMMIT inbox for those heights.
            if height in archived_heights:
                continue
            certificate = self.build_local(height)
            self.store(certificate)
            operation = certificate["value"].get("operation")
            if operation in {
                "governance.proposal.submit", "governance.ballot.submit",
                "governance.lifecycle.transition", "governance.decision",
                "governance.ruleset.activate", "treasury.ledger_event", "network.genesis",
                "identity.session.create", "identity.session.revoke",
                "identity.session.nonce.consume", "agent.identity.admit",
                "agent.identity.revoke", "network.node.admit",
                "identity.device.enroll", "identity.device.revoke",
            }:
                if self.command_handler is None:
                    raise CommitCertificateError("governance application recovery has no application handler")
                if self.command_handler(certificate["epoch"], height, certificate["value"],
                                        certificate["value_hash"]):
                    recovered += 1
            elif self.registry is not None and operation not in {"validator.epoch_transition", "treasury.snapshot.checkpoint", "network.genesis", "network.mainnet.activated"}:
                if self.registry.apply_consensus_command(
                    certificate["epoch"], height, certificate["value"],
                    certificate["value_hash"], historical_replay=True):
                    recovered += 1
            elif callable(getattr(self.registry, "record_consensus_application", None)):
                if self.registry.record_consensus_application(
                    certificate["epoch"], height, certificate["value_hash"]):
                    recovered += 1
        return recovered

    def set_checkpoint_anchor(self, epoch: int, height: int, state_root: str) -> None:
        if (isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0
                or isinstance(height, bool) or not isinstance(height, int) or height < 0):
            raise CommitCertificateError("invalid checkpoint anchor")
        if not isinstance(state_root, str) or len(state_root) != 64:
            raise CommitCertificateError("invalid checkpoint state root")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT height,state_root FROM checkpoint_anchors WHERE epoch=?",
                             (epoch,)).fetchone()
            if row and (height < row["height"] or
                        (height == row["height"] and state_root != row["state_root"])):
                raise CommitCertificateError("checkpoint anchor rollback or conflict")
            db.execute("INSERT OR REPLACE INTO checkpoint_anchors VALUES(?,?,?)",
                       (epoch, height, state_root))
            db.commit()

    def next_missing_height(self) -> int:
        with self._connect() as db:
            row = db.execute("SELECT MAX(height) AS h FROM commit_certificates WHERE epoch=?",
                             (self.engine.members.epoch,)).fetchone()
            anchor = db.execute("SELECT height FROM checkpoint_anchors WHERE epoch=?",
                                (self.engine.members.epoch,)).fetchone()
        highest = row["h"] if row["h"] is not None else -1
        if anchor is not None:
            highest = max(highest, anchor["height"])
        return highest + 1

    def latest_finalized_certificate(self) -> dict[str, Any]:
        """Return and cryptographically re-verify the newest archived BFT certificate."""
        epoch = self.engine.members.epoch
        with self._connect() as db:
            row = db.execute(
                "SELECT certificate_json FROM commit_certificates WHERE epoch=? ORDER BY height DESC LIMIT 1",
                (epoch,),
            ).fetchone()
        if row is None:
            raise CommitCertificateError("no locally archived BFT commit certificate")
        certificate = json.loads(row["certificate_json"])
        self.verify(certificate)
        return certificate

    def latest_finalized_tip(self) -> dict[str, Any]:
        """Return the newest locally archived BFT commit for the active epoch."""
        certificate = self.latest_finalized_certificate()
        return {"epoch": certificate["epoch"], "height": certificate["height"],
                "value_hash": certificate["value_hash"]}

    def sync_from_peer(self, p2p_node, peer_id: str, host: str, port: int,
                       start_height: int | None = None, limit: int = 100) -> int:
        """Async P2PNode callers should use async_sync_from_peer; kept as a guard."""
        raise RuntimeError("use await async_sync_from_peer(...) in an event loop")


async def async_sync_from_peer(store: CommitCertificateStore, p2p_node,
                               peer_id: str, host: str, port: int,
                               start_height: int | None = None, limit: int = 100) -> int:
    """Pull a bounded range, then verify and apply every certificate in order."""
    start = store.next_missing_height() if start_height is None else start_height
    response = await p2p_node.request(peer_id, host, port, "consensus.sync.request",
                                      {"start_height": start, "limit": limit})
    certificates = response.get("certificates")
    if not isinstance(certificates, list) or len(certificates) > limit:
        raise CommitCertificateError("peer returned an invalid sync batch")
    expected = start
    applied = 0
    for certificate in certificates:
        if not isinstance(certificate, Mapping) or certificate.get("height") != expected:
            raise CommitCertificateError("sync batch has a gap or is out of order")
        if store.import_and_apply(certificate):
            applied += 1
        expected += 1
    return applied
