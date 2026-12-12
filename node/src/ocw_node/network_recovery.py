"""Fail-closed recovery and rejoin orchestration for existing OCW nodes.

Recovery never repairs a possibly divergent live database in place. It builds a
clean replacement node, runs the complete UnifiedNodeBootstrap protocol against
operator-pinned trust anchors, and promotes that replacement only after every
bootstrap stage succeeds. The caller supplies the atomic service/process swap.
"""
from __future__ import annotations

import inspect
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from .bootstrap import BootstrapError, UnifiedNodeBootstrap

RECOVERY_PROTOCOL = "ocw-network-recovery-rejoin"
RECOVERY_VERSION = "0.1.0"
INCIDENTS = frozenset({
    "long_offline",
    "local_data_loss",
    "validator_set_changed",
    "history_conflict",
    "checkpoint_rollback",
    "operator_requested",
})
TERMINAL_STATES = frozenset({"admitted", "quarantined"})


class RecoveryError(RuntimeError):
    """Recovery could not establish a safe, verified rejoin."""


@dataclass
class RecoveryReport:
    protocol: str = RECOVERY_PROTOCOL
    version: str = RECOVERY_VERSION
    recovery_id: str = ""
    incident: str = ""
    status: str = "quarantined"
    stages: list[str] = field(default_factory=list)
    bootstrap_report: Any = None
    error: str | None = None


class RecoveryJournal:
    """Durable, append-only recovery state; a restart never implies admission."""

    def __init__(self, database: str | Path):
        self.database = str(database)
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS recovery_runs (
                recovery_id TEXT PRIMARY KEY, incident TEXT NOT NULL,
                status TEXT NOT NULL, started_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, detail_json BLOB NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS recovery_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                recovery_id TEXT NOT NULL, stage TEXT NOT NULL,
                created_at TEXT NOT NULL, detail_json BLOB NOT NULL,
                FOREIGN KEY(recovery_id) REFERENCES recovery_runs(recovery_id)
            )""")

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    def begin(self, recovery_id: str, incident: str, detail: Mapping[str, Any]) -> None:
        now = self._now()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO recovery_runs VALUES(?,?,?,?,?,?)",
                       (recovery_id, incident, "quarantined", now, now,
                        json.dumps(dict(detail), sort_keys=True, separators=(",", ":"))))
            db.execute("INSERT INTO recovery_events(recovery_id,stage,created_at,detail_json) VALUES(?,?,?,?)",
                       (recovery_id, "quarantined", now, "{}"))
            db.commit()

    def record(self, recovery_id: str, stage: str, status: str,
               detail: Mapping[str, Any] | None = None) -> None:
        if status not in TERMINAL_STATES and status not in {"running", "promoting"}:
            raise RecoveryError("invalid recovery journal status")
        now = self._now()
        payload = json.dumps(dict(detail or {}), sort_keys=True, separators=(",", ":"))
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT recovery_id FROM recovery_runs WHERE recovery_id=?",
                             (recovery_id,)).fetchone()
            if row is None:
                raise RecoveryError("unknown recovery ID")
            db.execute("UPDATE recovery_runs SET status=?,updated_at=? WHERE recovery_id=?",
                       (status, now, recovery_id))
            db.execute("INSERT INTO recovery_events(recovery_id,stage,created_at,detail_json) VALUES(?,?,?,?)",
                       (recovery_id, stage, now, payload))
            db.commit()

    def get(self, recovery_id: str) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute("SELECT * FROM recovery_runs WHERE recovery_id=?",
                             (recovery_id,)).fetchone()
            if row is None:
                return None
            events = db.execute(
                "SELECT stage,created_at,detail_json FROM recovery_events "
                "WHERE recovery_id=? ORDER BY sequence", (recovery_id,)
            ).fetchall()
        result = dict(row)
        result["detail"] = json.loads(result.pop("detail_json"))
        result["events"] = [
            {"stage": e["stage"], "created_at": e["created_at"],
             "detail": json.loads(e["detail_json"])} for e in events
        ]
        return result


class NetworkRecoveryCoordinator:
    """Recover by rebuilding from verified network state, never by trusting local state.

    replacement_factory creates a clean, isolated P2PNode configured with
    require_bootstrap=True and fresh Registry/BFT/Rules/Census/Governance stores.
    bootstrap_factory must return UnifiedNodeBootstrap configured with pinned
    genesis hashes and trusted peer pins. promote_replacement performs the
    deployment's atomic process/service pointer swap after successful admission.
    """

    def __init__(
        self,
        active_node: Any,
        journal: RecoveryJournal,
        replacement_factory: Callable[[], Any],
        bootstrap_factory: Callable[[Any], UnifiedNodeBootstrap],
        promote_replacement: Callable[[Any], Any],
    ):
        self.active_node = active_node
        self.journal = journal
        self.replacement_factory = replacement_factory
        self.bootstrap_factory = bootstrap_factory
        self.promote_replacement = promote_replacement
        self.last_report: RecoveryReport | None = None

    async def _call(self, callback, *args):
        value = callback(*args)
        return await value if inspect.isawaitable(value) else value

    async def recover(self, recovery_id: str, incident: str,
                      evidence: Mapping[str, Any] | None = None) -> RecoveryReport:
        if not isinstance(recovery_id, str) or not recovery_id or len(recovery_id) > 128:
            raise RecoveryError("recovery_id must be a non-empty string of at most 128 characters")
        if incident not in INCIDENTS:
            raise RecoveryError("unsupported recovery incident")
        if not isinstance(evidence or {}, Mapping):
            raise RecoveryError("recovery evidence must be an object")

        active = self.active_node
        # Quarantine first. No network activity or local repair may precede this.
        active.bootstrap_required = True
        active.bootstrap_ready = False
        active.bootstrap_stage = "quarantined"
        if getattr(active, "consensus_engine", None) is not None:
            active.consensus_engine.admission_gate = active._require_bootstrap_ready
        report = RecoveryReport(recovery_id=recovery_id, incident=incident)
        self.last_report = report
        self.journal.begin(recovery_id, incident, {
            "evidence": dict(evidence or {}),
            "active_node_role": "validator" if getattr(
                getattr(active, "consensus_engine", None), "is_validator", False
            ) else "observer",
        })
        replacement = None
        try:
            self.journal.record(recovery_id, "replacement_create", "running")
            replacement = await self._call(self.replacement_factory)
            if replacement is active:
                raise RecoveryError("recovery must use a separate replacement node")
            if getattr(replacement, "bootstrap_required", False) is not True:
                raise RecoveryError("replacement node must be constructed with require_bootstrap=True")
            if getattr(replacement, "bootstrap_ready", True) is not False:
                raise RecoveryError("replacement node must start quarantined")
            if getattr(replacement, "consensus_engine", None) is not None:
                raise RecoveryError("replacement node must start with a fresh BFT context")
            report.stages.append("replacement_create")
            self.journal.record(recovery_id, "replacement_create", "running")

            self.journal.record(recovery_id, "full_verified_bootstrap", "running")
            bootstrap = self.bootstrap_factory(replacement)
            if not isinstance(bootstrap, UnifiedNodeBootstrap):
                raise RecoveryError("bootstrap_factory must return UnifiedNodeBootstrap")
            bootstrap_report = await bootstrap.run()
            if (getattr(bootstrap_report, "status", None) != "admitted"
                    or replacement.bootstrap_ready is not True
                    or replacement.bootstrap_stage != "admitted"):
                raise RecoveryError("replacement did not complete every Unified Node Bootstrap check")
            report.bootstrap_report = bootstrap_report
            report.stages.append("full_verified_bootstrap")
            self.journal.record(recovery_id, "full_verified_bootstrap", "running", {
                "checkpoint_epoch": getattr(bootstrap_report, "checkpoint_epoch", None),
                "checkpoint_height": getattr(bootstrap_report, "checkpoint_height", None),
                "ruleset_hash": getattr(bootstrap_report, "ruleset_hash", None),
                "registry_state_root": getattr(bootstrap_report, "registry_state_root", None),
            })

            self.journal.record(recovery_id, "promotion", "promoting")
            await self._call(self.promote_replacement, replacement)
            # The replacement is now the admitted service instance. The old
            # instance remains quarantined and must never be re-enabled implicitly.
            active.bootstrap_ready = False
            active.bootstrap_stage = "retired_quarantined"
            report.stages.append("promotion")
            report.status = "admitted"
            self.journal.record(recovery_id, "admitted", "admitted")
            return report
        except Exception as exc:
            active.bootstrap_ready = False
            active.bootstrap_stage = "quarantined"
            if replacement is not None and replacement is not active:
                replacement.bootstrap_ready = False
                replacement.bootstrap_stage = "quarantined"
            report.status = "quarantined"
            report.error = f"{type(exc).__name__}: {exc}"
            try:
                self.journal.record(recovery_id, "recovery_failed", "quarantined",
                                    {"error": report.error})
            except Exception:
                pass
            if isinstance(exc, RecoveryError):
                raise
            raise RecoveryError(report.error) from exc
