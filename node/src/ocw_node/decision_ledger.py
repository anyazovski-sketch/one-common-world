"""BFT-finalized constitutional decisions for ONE COMMON WORLD.

A local governance tally is provisional. This ledger accepts a decision only as
an application command committed by the configured BFT validator set and archived
with a verifiable Commit Certificate.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Mapping

import rfc8785

from .bft import value_digest
from .governance import GovernanceError, GovernanceStore


class DecisionLedgerError(ValueError):
    """Invalid or conflicting constitutional decision ledger operation."""


DECISION_OPERATION = "governance.decision"


class ConstitutionalDecisionLedger:
    def __init__(self, database: str | Path, governance_store: GovernanceStore):
        self.database = str(database)
        self.governance_store = governance_store
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS finalized_decisions (
                proposal_id TEXT PRIMARY KEY,
                epoch INTEGER NOT NULL,
                height INTEGER NOT NULL,
                command_hash TEXT NOT NULL,
                decision_hash TEXT NOT NULL,
                bundle_json BLOB NOT NULL,
                UNIQUE(epoch, height)
            )""")

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def command_for(bundle: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(bundle, Mapping):
            raise DecisionLedgerError("governance decision bundle must be an object")
        proposal = bundle.get("proposal")
        decision = bundle.get("decision")
        if (not isinstance(proposal, Mapping) or not isinstance(decision, Mapping)
                or bundle.get("state") not in {"accepted", "rejected"}
                or decision.get("state") != bundle.get("state")):
            raise DecisionLedgerError("only a closed accepted/rejected proposal can enter BFT")
        return {"operation": DECISION_OPERATION, "proposal_bundle": dict(bundle)}

    def command_for_proposal(self, proposal_id: str) -> dict[str, Any]:
        bundle = self.governance_store.get_proposal(proposal_id)
        if bundle is None:
            raise DecisionLedgerError("unknown governance proposal")
        return self.command_for(bundle)

    def verify_command(self, command: Mapping[str, Any]) -> bool:
        if (not isinstance(command, Mapping)
                or set(command) != {"operation", "proposal_bundle"}
                or command.get("operation") != DECISION_OPERATION):
            raise DecisionLedgerError("malformed constitutional decision command")
        bundle = command["proposal_bundle"]
        if not isinstance(bundle, Mapping):
            raise DecisionLedgerError("decision command has no proposal bundle")
        # Validate signatures, electorate, all ballots and the deterministic tally
        # in an isolated store. Do not mutate the live governance state before BFT.
        with tempfile.TemporaryDirectory(prefix="ocw-decision-verify-") as directory:
            verifier = GovernanceStore(
                Path(directory) / "verify.sqlite3", self.governance_store.registry,
                self.governance_store.quorum_numerator,
                self.governance_store.quorum_denominator,
                self.governance_store.approval_numerator,
                self.governance_store.approval_denominator,
                census_manager=self.governance_store.census_manager,
                allow_legacy_electorate=self.governance_store.allow_legacy_electorate,
                rules_engine=self.governance_store.rules_engine,
                allow_legacy_rules=self.governance_store.allow_legacy_rules,
            )
            try:
                verifier.import_proposal_bundle(bundle)
            except (GovernanceError, KeyError, TypeError, ValueError) as exc:
                raise DecisionLedgerError("governance decision failed independent verification: " + str(exc)) from exc
        return True

    def apply_consensus_command(self, epoch: int, height: int,
                                command: Mapping[str, Any], command_hash: str) -> bool:
        self.verify_command(command)
        if value_digest(dict(command)) != command_hash:
            raise DecisionLedgerError("BFT command hash mismatch")
        bundle = command["proposal_bundle"]
        proposal_id = bundle["proposal"]["proposal_id"]
        decision_hash = hashlib.sha256(rfc8785.dumps(dict(bundle["decision"]))).hexdigest()
        encoded = rfc8785.dumps(dict(bundle))
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT epoch,height,command_hash,decision_hash FROM finalized_decisions WHERE proposal_id=?",
                (proposal_id,)).fetchone()
            if existing:
                if (existing["epoch"], existing["height"], existing["command_hash"], existing["decision_hash"]) != (
                    epoch, height, command_hash, decision_hash
                ):
                    raise DecisionLedgerError("proposal already has a conflicting BFT-finalized decision")
                db.commit()
                return False
            slot = db.execute(
                "SELECT proposal_id,command_hash FROM finalized_decisions WHERE epoch=? AND height=?",
                (epoch, height)).fetchone()
            if slot:
                raise DecisionLedgerError("BFT ledger slot already contains another governance decision")
            try:
                self.governance_store.import_proposal_bundle(bundle)
            except GovernanceError as exc:
                raise DecisionLedgerError("cannot apply finalized governance bundle: " + str(exc)) from exc
            db.execute("INSERT INTO finalized_decisions VALUES(?,?,?,?,?,?)",
                       (proposal_id, epoch, height, command_hash, decision_hash, encoded.decode("utf-8")))
            db.commit()
            return True

    def get(self, proposal_id: str) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute("SELECT * FROM finalized_decisions WHERE proposal_id=?",
                             (proposal_id,)).fetchone()
        if row is None:
            return None
        return {"proposal_id": row["proposal_id"], "epoch": row["epoch"],
                "height": row["height"], "command_hash": row["command_hash"],
                "decision_hash": row["decision_hash"], "bundle": json.loads(row["bundle_json"])}

    def export_finalized(self, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise DecisionLedgerError("limit must be between 1 and 100")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise DecisionLedgerError("offset must be a non-negative integer")
        with self._connect() as db:
            rows = db.execute(
                "SELECT proposal_id,epoch,height,command_hash,decision_hash,bundle_json "
                "FROM finalized_decisions ORDER BY epoch,height LIMIT ? OFFSET ?",
                (limit, offset)).fetchall()
        return [{
            "proposal_id": row["proposal_id"], "epoch": row["epoch"],
            "height": row["height"], "command_hash": row["command_hash"],
            "decision_hash": row["decision_hash"], "bundle": json.loads(row["bundle_json"]),
        } for row in rows]

    def export_range(self, start_height: int, limit: int = 100) -> list[dict[str, Any]]:
        if isinstance(start_height, bool) or not isinstance(start_height, int) or start_height < 0:
            raise DecisionLedgerError("start_height must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise DecisionLedgerError("limit must be between 1 and 100")
        with self._connect() as db:
            rows = db.execute(
                "SELECT bundle_json FROM finalized_decisions WHERE height>=? ORDER BY epoch,height LIMIT ?",
                (start_height, limit)).fetchall()
        return [json.loads(row["bundle_json"]) for row in rows]
