"""Automatic local-state attestation service for OCW validators.

The service derives every commitment from verified local stores, signs one
statement per (epoch, height), persists an anti-equivocation lock, and exposes
the statement to authenticated P2P peers. It never accepts caller-supplied
commitment values.
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path
from typing import Any

import rfc8785

from .constitutional_census import census_root
from .multi_source_verification import (
    COMPONENTS, MultiSourceVerificationError, create_state_attestation,
    state_commitment,
)
from .state_checkpoint import _validate_snapshot_contents, export_snapshot


class ValidatorAttestationError(ValueError):
    """Local stores cannot establish one complete, internally consistent state."""


class ValidatorStateAttestationService:
    """Compute, sign, cache and serve validator state attestations automatically."""

    def __init__(self, database: str | Path, *, private_key, validator_id: str,
                 checkpoint_manager, registry, rules_engine, epoch_store,
                 census_manager, governance_store):
        self.database = str(database)
        self.private_key = private_key
        self.validator_id = validator_id
        self.checkpoint_manager = checkpoint_manager
        self.registry = registry
        self.rules_engine = rules_engine
        self.epoch_store = epoch_store
        self.census_manager = census_manager
        self.governance_store = governance_store
        if not validator_id or not isinstance(validator_id, str):
            raise ValidatorAttestationError("validator_id is required")
        if (rules_engine is None or epoch_store is None or census_manager is None
                or governance_store is None or checkpoint_manager is None):
            raise ValidatorAttestationError("all verified OCW state stores are mandatory")
        if governance_store.registry is not registry:
            raise ValidatorAttestationError("Governance and attestation must share the same Registry")
        if governance_store.rules_engine is not rules_engine:
            raise ValidatorAttestationError("Governance and attestation must share the same Rules Engine")
        if governance_store.census_manager is not census_manager:
            raise ValidatorAttestationError("Governance and attestation must share the same Census manager")
        if census_manager.rules_engine is not rules_engine:
            raise ValidatorAttestationError("Census and attestation must share the same Rules Engine")
        if census_manager.checkpoint_manager is not checkpoint_manager:
            raise ValidatorAttestationError("Census and attestation must share the same checkpoint manager")
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS validator_attestations (
                epoch INTEGER NOT NULL,
                height INTEGER NOT NULL,
                statement_hash TEXT NOT NULL,
                attestation_json BLOB NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(epoch, height)
            )""")

    def _checkpoint_package(self, epoch: int, height: int) -> dict[str, Any]:
        try:
            package = self.checkpoint_manager.get_package(epoch, height)
            certificate = package["certificate"]
            self.checkpoint_manager.verify_certificate(certificate)
            snapshot = package["snapshot"]
            if (certificate["epoch"] != epoch or certificate["height"] != height
                    or snapshot["epoch"] != epoch or snapshot["height"] != height
                    or snapshot["state_root"] != certificate["state_root"]):
                raise ValueError("checkpoint package coordinates or root mismatch")
            _validate_snapshot_contents(snapshot)
            local_snapshot = export_snapshot(self.registry, epoch, height)
            if local_snapshot["state_root"] != certificate["state_root"]:
                raise ValueError("local Registry differs from the certified checkpoint")
            return package
        except Exception as exc:
            raise ValidatorAttestationError("checkpoint evidence is unavailable or invalid: " + str(exc)) from exc

    def _ruleset_head(self, epoch: int, height: int) -> str:
        try:
            history = self.rules_engine.history()
            active_hash = self.rules_engine.hash_at(epoch, height)
            self.rules_engine.verify_checkpoint_ruleset(epoch, height, active_hash)
            if not history or history[-1]["ruleset_hash"] != self.rules_engine.active_hash:
                raise ValueError("Ruleset history head does not match active ruleset")
            return state_commitment(history)
        except Exception as exc:
            raise ValidatorAttestationError("Ruleset history verification failed: " + str(exc)) from exc

    def _validator_head(self, epoch: int) -> str:
        try:
            chain = self.epoch_store.export_anchored_chain()
            members = self.epoch_store.validator_set_for_epoch(epoch)
            if members.epoch != epoch:
                raise ValueError("resolved validator set has the wrong epoch")
            return state_commitment({
                "genesis_epoch": self.epoch_store.genesis_set.epoch,
                "anchored_transitions": chain,
                "active_epoch": epoch,
                "active_validator_set_hash": __import__(
                    "ocw_node.epoch_transition", fromlist=["validator_set_hash"]
                ).validator_set_hash(members),
            })
        except Exception as exc:
            raise ValidatorAttestationError("validator epoch history verification failed: " + str(exc)) from exc

    def _verified_census_state(self, epoch: int, height: int) -> str:
        try:
            verified = []
            with sqlite3.connect(self.census_manager.database) as db:
                rows = db.execute(
                    "SELECT census_id,epoch,height,certificate_json,entries_json "
                    "FROM census_certificates ORDER BY epoch,height,census_id"
                ).fetchall()
            for census_id, census_epoch, census_height, certificate_raw, entries_raw in rows:
                if (census_epoch, census_height) > (epoch, height):
                    continue
                certificate = json.loads(certificate_raw)
                entries = json.loads(entries_raw)
                checkpoint = self._checkpoint_package(census_epoch, census_height)["certificate"]
                self.census_manager.verify_certificate(certificate, checkpoint)
                statement = certificate["statement"]
                if statement["census_id"] != census_id:
                    raise ValueError("stored Census ID differs from its certificate")
                if (entries != sorted(entries, key=lambda item: item["one_id"])
                        or len({item["one_id"] for item in entries}) != len(entries)
                        or len(entries) != statement["entry_count"]
                        or census_root(entries) != statement["census_root"]):
                    raise ValueError("stored Census roster does not match its certified root")
                if self.census_manager.entries_for(census_id) != entries:
                    raise ValueError("Census roster readback mismatch")
                verified.append({"certificate": certificate, "entries": entries})
            return state_commitment(verified)
        except Exception as exc:
            raise ValidatorAttestationError("Census store verification failed: " + str(exc)) from exc

    def compute_commitments(self, epoch: int, height: int) -> dict[str, str]:
        if any(isinstance(value, bool) or not isinstance(value, int) or value < 0
               for value in (epoch, height)):
            raise ValidatorAttestationError("epoch and height must be non-negative integers")
        package = self._checkpoint_package(epoch, height)
        certificate = package["certificate"]
        commitments = {
            "checkpoint_certificate_hash": state_commitment(certificate),
            "registry_state_root": package["snapshot"]["state_root"],
            "ruleset_history_head": self._ruleset_head(epoch, height),
            "validator_history_head": self._validator_head(epoch),
            "census_state_hash": self._verified_census_state(epoch, height),
            "governance_state_hash": self.governance_store.state_hash(),
        }
        if set(commitments) != set(COMPONENTS):
            raise ValidatorAttestationError("internal commitment set is incomplete")
        for value in commitments.values():
            if not isinstance(value, str) or len(value) != 64:
                raise ValidatorAttestationError("a local state commitment is malformed")
        return commitments

    def attest(self, epoch: int, height: int) -> dict[str, Any]:
        commitments = self.compute_commitments(epoch, height)
        attestation = create_state_attestation(
            self.private_key, self.validator_id, epoch, height, commitments)
        encoded = rfc8785.dumps(attestation)
        digest = state_commitment({key: value for key, value in attestation.items()
                                   if key != "signature"})
        with sqlite3.connect(self.database, timeout=30) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT statement_hash,attestation_json FROM validator_attestations "
                "WHERE epoch=? AND height=?", (epoch, height)
            ).fetchone()
            if row is not None:
                if row[0] != digest or bytes(row[1]) != encoded:
                    db.rollback()
                    raise ValidatorAttestationError(
                        "persistent anti-equivocation lock prevents a second statement for this checkpoint")
                db.commit()
                return json.loads(row[1])
            db.execute(
                "INSERT INTO validator_attestations(epoch,height,statement_hash,attestation_json) "
                "VALUES(?,?,?,?)", (epoch, height, digest, encoded))
            db.commit()
        return attestation

    def latest_checkpoint(self, epoch: int) -> int | None:
        """Return the newest locally stored certified checkpoint height for an epoch."""
        try:
            with sqlite3.connect(self.checkpoint_manager.database) as db:
                row = db.execute(
                    "SELECT MAX(height) FROM checkpoint_certificates WHERE epoch=?", (epoch,)
                ).fetchone()
            return None if row is None or row[0] is None else int(row[0])
        except Exception as exc:
            raise ValidatorAttestationError("cannot inspect local checkpoint index: " + str(exc)) from exc

    async def refresh_latest(self, epoch: int) -> dict[str, Any] | None:
        height = self.latest_checkpoint(epoch)
        if height is None:
            return None
        return await asyncio.to_thread(self.attest, epoch, height)

    async def run_forever(self, epoch_provider, interval_seconds: float = 10.0) -> None:
        """Refresh and persist the latest checkpoint attestation until cancelled."""
        if not callable(epoch_provider) or interval_seconds < 1:
            raise ValidatorAttestationError("invalid automatic attestation scheduler configuration")
        while True:
            try:
                epoch = epoch_provider()
                if hasattr(epoch, "__await__"):
                    epoch = await epoch
                await self.refresh_latest(epoch)
            except asyncio.CancelledError:
                raise
            except Exception:
                # A missing/incomplete local checkpoint must never produce an attestation.
                pass
            await asyncio.sleep(interval_seconds)
