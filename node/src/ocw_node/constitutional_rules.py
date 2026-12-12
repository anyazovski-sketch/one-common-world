"""Versioned, deterministic constitutional rulesets for OCW governance.

A ruleset is a machine-readable interpretation of ratified constitutional text.
Only a BFT-finalized activation command may advance the local ruleset history.
The genesis ruleset is an explicit trust anchor supplied by node operators.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Callable, Mapping

import rfc8785


class RulesEngineError(ValueError):
    """Invalid, unratified, or conflicting constitutional ruleset."""


RULESET_PROTOCOL = "ocw-constitutional-ruleset"
RULESET_VERSION = "0.1.0"
ACTIVATION_OPERATION = "governance.ruleset.activate"
RULESET_DOMAIN = b"OCW-CONSTITUTIONAL-RULESET-V1\n"
ACTIVATION_FIELDS = {
    "protocol", "protocol_version", "revision", "previous_ruleset_hash",
    "ruleset_hash", "rules",
}


def default_ruleset() -> dict[str, Any]:
    """Provisional OCW 0.1 baseline; not a claim of constitutional ratification."""
    return {
        "protocol": RULESET_PROTOCOL,
        "protocol_version": RULESET_VERSION,
        "revision": 1,
        "rules": {
            "governance": {
                "quorum": {"numerator": 1, "denominator": 2},
                "approval": {"numerator": 2, "denominator": 3},
                "amendment_approval": {"numerator": 3, "denominator": 4},
                "vote_duration_seconds": 604800,
            },
            "census": {"eligible_statuses": ["active"], "one_vote_per_one_id": True},
            "validators": {
                "minimum_count": 4,
                "require_one_id_control": True,
                "require_new_key_proof": True,
                "epoch_step": 1,
                "transition_quorum": "2f+1",
            },
        },
    }


def _ratio(value: Any, name: str, *, greater_than_half: bool = False) -> dict[str, int]:
    if not isinstance(value, Mapping) or set(value) != {"numerator", "denominator"}:
        raise RulesEngineError(name + " must contain numerator and denominator")
    n, d = value["numerator"], value["denominator"]
    if any(isinstance(x, bool) or not isinstance(x, int) for x in (n, d)):
        raise RulesEngineError(name + " ratio values must be integers")
    if d <= 0 or n < 0 or n > d or (name == "quorum" and n == 0) or (greater_than_half and 2 * n <= d):
        raise RulesEngineError(name + " ratio is outside permitted bounds")
    return {"numerator": n, "denominator": d}


def validate_ruleset(value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != ACTIVATION_FIELDS - {"previous_ruleset_hash", "ruleset_hash"}:
        raise RulesEngineError("malformed constitutional ruleset")
    if value.get("protocol") != RULESET_PROTOCOL or value.get("protocol_version") != RULESET_VERSION:
        raise RulesEngineError("unsupported constitutional ruleset")
    revision = value.get("revision")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise RulesEngineError("ruleset revision must be a positive integer")
    rules = value.get("rules")
    if not isinstance(rules, Mapping) or set(rules) != {"governance", "census", "validators"}:
        raise RulesEngineError("rules must define governance, census and validators")
    governance = rules["governance"]
    if not isinstance(governance, Mapping) or set(governance) != {
        "quorum", "approval", "amendment_approval", "vote_duration_seconds"
    }:
        raise RulesEngineError("malformed governance rules")
    duration = governance["vote_duration_seconds"]
    if isinstance(duration, bool) or not isinstance(duration, int) or duration < 60:
        raise RulesEngineError("vote duration must be at least 60 seconds")
    census = rules["census"]
    if (not isinstance(census, Mapping) or set(census) != {"eligible_statuses", "one_vote_per_one_id"}
            or census["one_vote_per_one_id"] is not True
            or not isinstance(census["eligible_statuses"], list)
            or not census["eligible_statuses"]
            or any(not isinstance(x, str) or not x for x in census["eligible_statuses"])
            or census["eligible_statuses"] != sorted(set(census["eligible_statuses"]))):
        raise RulesEngineError("invalid census eligibility rules")
    validators = rules["validators"]
    if not isinstance(validators, Mapping) or set(validators) != {
        "minimum_count", "require_one_id_control", "require_new_key_proof",
        "epoch_step", "transition_quorum"
    }:
        raise RulesEngineError("malformed validator rules")
    minimum, step = validators["minimum_count"], validators["epoch_step"]
    if any(isinstance(x, bool) or not isinstance(x, int) for x in (minimum, step)):
        raise RulesEngineError("validator minimum and epoch step must be integers")
    if minimum < 4 or step != 1 or validators["require_one_id_control"] is not True:
        raise RulesEngineError("validator safety invariants cannot be weakened")
    if validators["require_new_key_proof"] is not True or validators["transition_quorum"] != "2f+1":
        raise RulesEngineError("validator proof/quorum invariants cannot be weakened")
    return {
        "protocol": RULESET_PROTOCOL, "protocol_version": RULESET_VERSION, "revision": revision,
        "rules": {
            "governance": {
                "quorum": _ratio(governance["quorum"], "quorum"),
                "approval": _ratio(governance["approval"], "approval", greater_than_half=True),
                "amendment_approval": _ratio(governance["amendment_approval"], "amendment approval", greater_than_half=True),
                "vote_duration_seconds": duration,
            },
            "census": {"eligible_statuses": list(census["eligible_statuses"]),
                       "one_vote_per_one_id": True},
            "validators": dict(validators),
        },
    }


def ruleset_hash(ruleset: Mapping[str, Any]) -> str:
    normalized = validate_ruleset(ruleset)
    return hashlib.sha256(RULESET_DOMAIN + rfc8785.dumps(normalized)).hexdigest()


def apply_patch(current: Mapping[str, Any], patch: Mapping[str, Any]) -> dict[str, Any]:
    """Apply a closed, allow-listed patch; unknown paths fail closed."""
    if not isinstance(patch, Mapping) or not patch:
        raise RulesEngineError("rules_patch must be a non-empty object")
    result = json.loads(rfc8785.dumps(validate_ruleset(current)))
    allowed = {
        "governance.quorum", "governance.approval",
        "governance.amendment_approval", "governance.vote_duration_seconds",
        "census.eligible_statuses",
    }
    for path, value in patch.items():
        if path not in allowed:
            raise RulesEngineError("rules_patch path is not permitted: " + str(path))
        section, key = path.split(".", 1)
        result["rules"][section][key] = value
    result["revision"] += 1
    return validate_ruleset(result)


class ConstitutionalRulesEngine:
    """Append-only ruleset history. verify_bundle must independently verify a ratified decision."""

    def __init__(self, database: str | Path, genesis_ruleset: Mapping[str, Any],
                 verify_bundle: Callable[[Mapping[str, Any]], bool]):
        self.database = str(database)
        self.verify_bundle = verify_bundle
        genesis = validate_ruleset(genesis_ruleset)
        if genesis["revision"] != 1:
            raise RulesEngineError("trusted genesis ruleset must have revision 1")
        if not callable(verify_bundle):
            raise RulesEngineError("an independent governance-bundle verifier is required")
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS constitutional_rulesets (
                revision INTEGER PRIMARY KEY, ruleset_hash TEXT NOT NULL UNIQUE,
                previous_hash TEXT, activation_epoch INTEGER NOT NULL,
                activation_height INTEGER NOT NULL, ruleset_json BLOB NOT NULL,
                proposal_id TEXT, activation_command_json BLOB)""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(constitutional_rulesets)")}
            if "activation_command_json" not in columns:
                db.execute("ALTER TABLE constitutional_rulesets ADD COLUMN activation_command_json BLOB")
            db.execute("""CREATE TABLE IF NOT EXISTS ruleset_bootstrap_state (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                verified_revision INTEGER, verified_hash TEXT)""")
            db.execute("INSERT OR IGNORE INTO ruleset_bootstrap_state VALUES(1,NULL,NULL)")
            # A process restart invalidates the previous readiness assertion.
            # The node must re-confirm the current head with an active validator quorum.
            db.execute("UPDATE ruleset_bootstrap_state SET verified_revision=NULL,verified_hash=NULL WHERE singleton=1")
            row = db.execute("SELECT ruleset_hash,ruleset_json FROM constitutional_rulesets WHERE revision=1").fetchone()
            encoded = rfc8785.dumps(genesis)
            if row is None:
                db.execute("""INSERT INTO constitutional_rulesets
                    (revision,ruleset_hash,previous_hash,activation_epoch,activation_height,
                     ruleset_json,proposal_id,activation_command_json)
                    VALUES(1,?,NULL,0,0,?,NULL,NULL)""",
                           (ruleset_hash(genesis), encoded))
            elif row[0] != ruleset_hash(genesis) or bytes(row[1]) != encoded:
                raise RulesEngineError("configured genesis ruleset conflicts with persisted trust anchor")

    def active(self) -> dict[str, Any]:
        with sqlite3.connect(self.database) as db:
            row = db.execute("SELECT ruleset_json FROM constitutional_rulesets ORDER BY revision DESC LIMIT 1").fetchone()
        return json.loads(row[0])

    @property
    def active_hash(self) -> str:
        return ruleset_hash(self.active())

    @property
    def active_revision(self) -> int:
        return self.active()["revision"]

    def get_by_hash(self, digest: str) -> dict[str, Any]:
        with sqlite3.connect(self.database) as db:
            row = db.execute(
                "SELECT ruleset_json FROM constitutional_rulesets WHERE ruleset_hash=?",
                (digest,)).fetchone()
        if row is None:
            raise RulesEngineError("unknown or unratified ruleset hash")
        rules = json.loads(row[0])
        if ruleset_hash(rules) != digest:
            raise RulesEngineError("persisted ruleset hash verification failed")
        return rules

    def hash_at(self, epoch: int, height: int) -> str:
        if any(isinstance(x, bool) or not isinstance(x, int) or x < 0 for x in (epoch, height)):
            raise RulesEngineError("checkpoint epoch/height must be non-negative integers")
        with sqlite3.connect(self.database) as db:
            row = db.execute(
                "SELECT ruleset_hash FROM constitutional_rulesets "
                "WHERE activation_epoch < ? OR (activation_epoch = ? AND activation_height <= ?) "
                "ORDER BY activation_epoch DESC, activation_height DESC, revision DESC LIMIT 1",
                (epoch, epoch, height)).fetchone()
        if row is None:
            raise RulesEngineError("no constitutional ruleset is active at this checkpoint")
        return row[0]

    def verify_checkpoint_ruleset(self, epoch: int, height: int, digest: str) -> bool:
        if self.hash_at(epoch, height) != digest:
            raise RulesEngineError("checkpoint references a stale or non-active ruleset")
        self.get_by_hash(digest)
        return True

    @property
    def bootstrap_verified(self) -> bool:
        active = self.active()
        digest = ruleset_hash(active)
        with sqlite3.connect(self.database) as db:
            row = db.execute(
                "SELECT verified_revision,verified_hash FROM ruleset_bootstrap_state WHERE singleton=1"
            ).fetchone()
        return row is not None and row[0] == active["revision"] and row[1] == digest

    def require_bootstrap_verified(self) -> None:
        if not self.bootstrap_verified:
            raise RulesEngineError(
                "ruleset history has not been confirmed against the active validator quorum"
            )

    def mark_bootstrap_verified(self, revision: int, digest: str) -> None:
        active = self.active()
        if (isinstance(revision, bool) or not isinstance(revision, int)
                or revision != active["revision"] or digest != ruleset_hash(active)):
            raise RulesEngineError("cannot mark an unverified or non-current ruleset head as bootstrapped")
        with sqlite3.connect(self.database) as db:
            db.execute(
                "UPDATE ruleset_bootstrap_state SET verified_revision=?,verified_hash=? WHERE singleton=1",
                (revision, digest))
            db.commit()

    def history(self) -> list[dict[str, Any]]:
        """Return the locally stored, hash-linked ruleset metadata from genesis."""
        with sqlite3.connect(self.database) as db:
            rows = db.execute(
                "SELECT revision,ruleset_hash,previous_hash,activation_epoch,activation_height,"
                "ruleset_json,proposal_id,activation_command_json "
                "FROM constitutional_rulesets ORDER BY revision").fetchall()
        result = []
        previous = None
        expected_revision = 1
        for row in rows:
            revision, digest, parent, epoch, height, encoded, proposal_id, command = row
            rules = json.loads(encoded)
            if revision != expected_revision or rules["revision"] != revision or ruleset_hash(rules) != digest:
                raise RulesEngineError("local ruleset history is incomplete or corrupt")
            if revision == 1:
                if parent is not None or epoch != 0 or height != 0:
                    raise RulesEngineError("invalid constitutional genesis history record")
            elif parent != previous:
                raise RulesEngineError("ruleset activation history has a broken parent hash")
            if revision > 1:
                prior = result[-1]
                if (epoch, height) <= (prior["activation_epoch"], prior["activation_height"]):
                    raise RulesEngineError("ruleset activation positions are not strictly increasing")
            result.append({
                "revision": revision, "ruleset_hash": digest, "previous_ruleset_hash": parent,
                "activation_epoch": epoch, "activation_height": height,
                "ruleset": rules, "proposal_id": proposal_id,
                "activation_command": None if command is None else json.loads(command),
            })
            previous = digest
            expected_revision += 1
        if not result:
            raise RulesEngineError("constitutional genesis ruleset is missing")
        return result

    def import_certified_history(self, package: Mapping[str, Any],
                                 verify_certificate: Callable[[Mapping[str, Any]], bool]) -> int:
        """Import sequential ruleset activations only after caller verifies each historical BFT certificate."""
        if not isinstance(package, Mapping) or set(package) != {
            "protocol", "protocol_version", "genesis_hash", "start_revision",
            "head_revision", "head_hash", "has_more", "activations"
        }:
            raise RulesEngineError("malformed ruleset history package")
        if package["protocol"] != "ocw-ruleset-history" or package["protocol_version"] != "0.1.0":
            raise RulesEngineError("unsupported ruleset history package")
        genesis_hash = self.history()[0]["ruleset_hash"]
        if package["genesis_hash"] != genesis_hash:
            raise RulesEngineError("ruleset history does not match the locally trusted genesis anchor")
        start_revision = package["start_revision"]
        if isinstance(start_revision, bool) or not isinstance(start_revision, int) or start_revision < 1:
            raise RulesEngineError("invalid ruleset history page start revision")
        if not isinstance(package["has_more"], bool):
            raise RulesEngineError("ruleset history has_more flag must be boolean")
        head_revision = package["head_revision"]
        head_hash = package["head_hash"]
        if (isinstance(head_revision, bool) or not isinstance(head_revision, int)
                or head_revision < start_revision or not isinstance(head_hash, str)
                or len(head_hash) != 64):
            raise RulesEngineError("invalid certified ruleset history head")
        if self.active_revision < start_revision:
            raise RulesEngineError("ruleset history page starts after the locally verified revision")
        activations = package["activations"]
        if not isinstance(activations, list) or len(activations) > 25:
            raise RulesEngineError("invalid or excessive ruleset history page")
        if package["has_more"] and not activations:
            raise RulesEngineError("empty ruleset history page cannot claim more records")
        imported = 0
        for index, item in enumerate(activations):
            expected_page_revision = start_revision + index + 1
            if not isinstance(item, Mapping) or set(item) != {"epoch", "height", "commit_certificate"}:
                raise RulesEngineError("malformed certified ruleset activation entry")
            certificate = item["commit_certificate"]
            if not isinstance(certificate, Mapping) or verify_certificate(certificate) is not True:
                raise RulesEngineError("ruleset activation lacks a valid historical BFT commit certificate")
            if (certificate.get("epoch") != item["epoch"] or certificate.get("height") != item["height"]
                    or not isinstance(certificate.get("value"), Mapping)
                    or certificate["value"].get("operation") != ACTIVATION_OPERATION):
                raise RulesEngineError("commit certificate does not identify this ruleset activation")
            command = certificate["value"]
            current_history = self.history()
            next_revision = current_history[-1]["revision"] + 1
            revision = command.get("ruleset", {}).get("revision")
            if revision != expected_page_revision:
                raise RulesEngineError("ruleset history page is not contiguous or ordered")
            if revision < next_revision:
                existing = current_history[revision - 1]
                proposal_id = command.get("proposal_bundle", {}).get("proposal", {}).get("proposal_id")
                if (existing["ruleset_hash"] != command.get("ruleset_hash")
                        or existing["previous_ruleset_hash"] != command.get("previous_ruleset_hash")
                        or existing["activation_epoch"] != item["epoch"]
                        or existing["activation_height"] != item["height"]
                        or existing["proposal_id"] != proposal_id
                        or (existing["activation_command"] is not None
                            and existing["activation_command"] != command)):
                    raise RulesEngineError("certified history conflicts with an already trusted local revision")
                continue
            if revision != next_revision:
                raise RulesEngineError("ruleset history contains a skipped or reordered revision")
            self.verify_command(command)
            if self.apply_consensus_command(item["epoch"], item["height"], command):
                imported += 1
        if not package["has_more"]:
            latest = self.history()[-1]
            if latest["revision"] != head_revision or latest["ruleset_hash"] != head_hash:
                raise RulesEngineError("complete history page does not match the advertised ruleset head")
        elif self.active_revision >= head_revision:
            raise RulesEngineError("history page claims more activations beyond its advertised head")
        return imported

    def activation_command(self, accepted_bundle: Mapping[str, Any]) -> dict[str, Any]:
        if self.verify_bundle(accepted_bundle) is not True:
            raise RulesEngineError("governance verifier did not confirm the amendment bundle")
        proposal = accepted_bundle.get("proposal", {})
        decision = accepted_bundle.get("decision", {})
        if (accepted_bundle.get("state") != "accepted" or decision.get("state") != "accepted"
                or proposal.get("kind") != "constitution_amendment"):
            raise RulesEngineError("ruleset changes require an accepted constitutional amendment")
        payload = proposal.get("payload", {})
        if not isinstance(payload, Mapping) or "rules_patch" not in payload:
            raise RulesEngineError("accepted amendment has no machine-readable rules_patch")
        current = self.active()
        next_rules = apply_patch(current, payload["rules_patch"])
        return {
            "operation": ACTIVATION_OPERATION,
            "previous_ruleset_hash": ruleset_hash(current),
            "proposal_bundle": dict(accepted_bundle),
            "ruleset": next_rules,
            "ruleset_hash": ruleset_hash(next_rules),
        }

    def verify_command(self, command: Mapping[str, Any]) -> bool:
        if (not isinstance(command, Mapping) or set(command) != {
            "operation", "previous_ruleset_hash", "proposal_bundle", "ruleset", "ruleset_hash"
        } or command.get("operation") != ACTIVATION_OPERATION):
            raise RulesEngineError("malformed ruleset activation command")
        if command["previous_ruleset_hash"] != self.active_hash:
            raise RulesEngineError("ruleset activation does not extend the active ruleset")
        expected = self.activation_command(command["proposal_bundle"])
        if (expected["ruleset"] != command["ruleset"]
                or expected["ruleset_hash"] != command["ruleset_hash"]):
            raise RulesEngineError("ruleset does not match the ratified amendment patch")
        return True

    def apply_consensus_command(self, epoch: int, height: int,
                                command: Mapping[str, Any]) -> bool:
        if any(isinstance(x, bool) or not isinstance(x, int) or x < 0 for x in (epoch, height)):
            raise RulesEngineError("activation epoch and height must be non-negative integers")
        rules = validate_ruleset(command.get("ruleset", {}))
        digest = command.get("ruleset_hash")
        previous = command.get("previous_ruleset_hash")
        proposal_id = command.get("proposal_bundle", {}).get("proposal", {}).get("proposal_id")
        with sqlite3.connect(self.database) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT ruleset_hash,previous_hash,activation_epoch,activation_height,activation_command_json "
                             "FROM constitutional_rulesets WHERE revision=?",
                             (rules["revision"],)).fetchone()
            if row:
                stored_command = None if row[4] is None else json.loads(row[4])
                if (row[0] == digest and row[1] == previous
                        and row[2] == epoch and row[3] == height
                        and (stored_command is None or stored_command == dict(command))):
                    db.commit()
                    return False
                raise RulesEngineError("conflicting ruleset at an already activated revision")
            self.verify_command(command)
            current = db.execute("SELECT revision,ruleset_hash,activation_epoch,activation_height "
                                 "FROM constitutional_rulesets ORDER BY revision DESC LIMIT 1").fetchone()
            if current[0] + 1 != rules["revision"] or current[1] != previous:
                raise RulesEngineError("ruleset history is not contiguous")
            if (epoch, height) <= (current[2], current[3]):
                raise RulesEngineError("ruleset activation must occur after the previous activation")
            db.execute("""INSERT INTO constitutional_rulesets
                (revision,ruleset_hash,previous_hash,activation_epoch,activation_height,
                 ruleset_json,proposal_id,activation_command_json)
                VALUES(?,?,?,?,?,?,?,?)""",
                       (rules["revision"], digest, previous, epoch, height,
                        rfc8785.dumps(rules), proposal_id,
                        rfc8785.dumps(dict(command))))
            readiness = db.execute(
                "SELECT verified_revision,verified_hash FROM ruleset_bootstrap_state WHERE singleton=1"
            ).fetchone()
            if readiness is not None and readiness[0] == current[0] and readiness[1] == current[1]:
                db.execute(
                    "UPDATE ruleset_bootstrap_state SET verified_revision=?,verified_hash=? WHERE singleton=1",
                    (rules["revision"], digest))
            db.commit()
        return True
