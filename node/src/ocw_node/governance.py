"""Constitutional governance primitives for ONE COMMON WORLD.

Human and AI participants are deliberately represented by the same ONE ID ballot:
one verified ONE ID may cast one ballot per proposal. This SQLite implementation
is a reference node-local store; P2P replication does not itself create consensus.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto import raw_public_key_bytes
from .one_id import verify_one_id, _public_key_from_text

ACTION_DOMAIN = b"OCW-GOVERNANCE-ACTION-V1\n"
PROPOSAL_KINDS = {"validator_set", "constitution_amendment", "general", "referendum", "initiative"}
STATES = {"discussion", "voting", "accepted", "rejected", "expired"}


class GovernanceError(ValueError):
    """Invalid governance action, identity, proposal, or vote."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _digest(value: Any) -> str:
    return hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def _signed_payload(record: Mapping[str, Any]) -> dict[str, Any]:
    unsigned = dict(record)
    unsigned.pop("signature", None)
    return unsigned


def _verify_identity(registry, one_id: str, public_key: Ed25519PublicKey) -> dict[str, Any]:
    document = registry.get_current(one_id)
    if not isinstance(document, Mapping):
        raise GovernanceError("ONE ID is not present in the local verified registry")
    try:
        verify_one_id(document, expected_one_id=one_id)
        controller = _public_key_from_text(document["controller"]["public_key"])
    except Exception as exc:
        raise GovernanceError("ONE ID document is invalid: " + str(exc)) from exc
    if raw_public_key_bytes(controller) != raw_public_key_bytes(public_key):
        raise GovernanceError("signing key is not the current ONE ID controller")
    return dict(document)


class GovernanceStore:
    """Persistent proposals, discussion, equal ONE ID ballots and decision certificates.

    Rules are explicit protocol parameters and must be loaded from the ratified
    Constitution by the integrating application. Defaults are conservative but
    are not a claim that the current OCW Constitution has already ratified them.
    """
    def __init__(self, database: str | Path, registry,
                 quorum_numerator: int = 1, quorum_denominator: int = 2,
                 approval_numerator: int = 2, approval_denominator: int = 3,
                 census_manager=None, allow_legacy_electorate: bool = False,
                 rules_engine=None, allow_legacy_rules: bool = False):
        for n, d, label in ((quorum_numerator, quorum_denominator, "quorum"),
                            (approval_numerator, approval_denominator, "approval")):
            if any(isinstance(x, bool) or not isinstance(x, int) for x in (n, d)) or d <= 0 or n < 0 or n > d:
                raise GovernanceError("invalid " + label + " ratio")
        if approval_numerator * 2 <= approval_denominator:
            raise GovernanceError("approval threshold must be strictly greater than one half")
        self.database = str(database)
        self.registry = registry
        self.quorum_numerator, self.quorum_denominator = quorum_numerator, quorum_denominator
        self.approval_numerator, self.approval_denominator = approval_numerator, approval_denominator
        self.census_manager = census_manager
        self.rules_engine = rules_engine
        if not isinstance(allow_legacy_rules, bool):
            raise GovernanceError("allow_legacy_rules must be boolean")
        self.allow_legacy_rules = allow_legacy_rules
        self.admission_gate = None
        if self.census_manager is not None and self.rules_engine is None and not self.allow_legacy_rules:
            raise GovernanceError("a Constitutional Rules Engine is mandatory when Census is configured")
        if self.rules_engine is not None and (
            self.census_manager is None or self.census_manager.rules_engine is not self.rules_engine
        ):
            raise GovernanceError("Governance and Constitutional Census must share the same Rules Engine")
        if self.rules_engine is not None:
            try:
                active = self.rules_engine.active()["rules"]["governance"]
                expected = (active["quorum"]["numerator"], active["quorum"]["denominator"],
                            active["approval"]["numerator"], active["approval"]["denominator"])
                supplied = (quorum_numerator, quorum_denominator,
                            approval_numerator, approval_denominator)
                if supplied != expected:
                    raise GovernanceError("caller-supplied thresholds differ from active constitutional rules")
            except GovernanceError:
                raise
            except Exception as exc:
                raise GovernanceError("cannot load active constitutional ruleset: " + str(exc)) from exc
        if not isinstance(allow_legacy_electorate, bool):
            raise GovernanceError("allow_legacy_electorate must be boolean")
        self.allow_legacy_electorate = allow_legacy_electorate
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS governance_proposals (
                proposal_id TEXT PRIMARY KEY, proposal_json BLOB NOT NULL,
                state TEXT NOT NULL, created_at INTEGER NOT NULL, voting_started_at INTEGER,
                closed_at INTEGER, decision_json BLOB)""")
            db.execute("""CREATE TABLE IF NOT EXISTS governance_comments (
                comment_id TEXT PRIMARY KEY, proposal_id TEXT NOT NULL,
                comment_json BLOB NOT NULL, created_at INTEGER NOT NULL,
                FOREIGN KEY(proposal_id) REFERENCES governance_proposals(proposal_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS governance_ballots (
                proposal_id TEXT NOT NULL, one_id TEXT NOT NULL, ballot_json BLOB NOT NULL,
                created_at INTEGER NOT NULL, PRIMARY KEY(proposal_id, one_id),
                FOREIGN KEY(proposal_id) REFERENCES governance_proposals(proposal_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS governance_events (
                event_id TEXT PRIMARY KEY, proposal_id TEXT NOT NULL, event_type TEXT NOT NULL,
                event_json BLOB NOT NULL, created_at INTEGER NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS governance_electorate (
                proposal_id TEXT NOT NULL, one_id TEXT NOT NULL,
                PRIMARY KEY(proposal_id, one_id),
                FOREIGN KEY(proposal_id) REFERENCES governance_proposals(proposal_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS governance_census_bindings (
                proposal_id TEXT PRIMARY KEY, census_id TEXT NOT NULL,
                census_certificate_json BLOB NOT NULL,
                checkpoint_certificate_json BLOB NOT NULL,
                census_entries_json BLOB NOT NULL,
                FOREIGN KEY(proposal_id) REFERENCES governance_proposals(proposal_id))""")

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def _sign(self, body: Mapping[str, Any], one_id: str, private_key: Ed25519PrivateKey) -> dict[str, Any]:
        identity = _verify_identity(self.registry, one_id, private_key.public_key())
        unsigned = {**dict(body), "signer_one_id": one_id,
                    "signer_identity_revision": identity["revision"],
                    "signer_public_key": identity["controller"]["public_key"]}
        signature = private_key.sign(ACTION_DOMAIN + rfc8785.dumps(unsigned))
        return {**unsigned, "signature": _b64e(signature)}

    def _verify_action(self, action: Mapping[str, Any]) -> bool:
        required = {"signer_one_id", "signer_identity_revision", "signer_public_key", "signature"}
        if not isinstance(action, Mapping) or not required.issubset(action):
            raise GovernanceError("malformed signed governance action")
        identity = _verify_identity(self.registry, action["signer_one_id"],
                                    _public_key_from_text(action["signer_public_key"]))
        if identity["revision"] != action["signer_identity_revision"]:
            raise GovernanceError("governance action uses a stale ONE ID controller revision")
        unsigned = _signed_payload(action)
        try:
            _public_key_from_text(action["signer_public_key"]).verify(
                base64.urlsafe_b64decode(action["signature"] + "=" * ((4-len(action["signature"])%4)%4)),
                ACTION_DOMAIN + rfc8785.dumps(unsigned))
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise GovernanceError("invalid governance action signature") from exc
        return True

    def _require_admission(self) -> None:
        if self.admission_gate is not None:
            self.admission_gate()

    def create_proposal(self, one_id: str, private_key: Ed25519PrivateKey, kind: str,
                        title: str, rationale: str, payload: Mapping[str, Any],
                        now: int | None = None) -> dict[str, Any]:
        self._require_admission()
        if kind not in PROPOSAL_KINDS or not isinstance(title, str) or not title.strip() or len(title) > 200:
            raise GovernanceError("invalid proposal kind or title")
        if not isinstance(rationale, str) or not rationale.strip() or len(rationale) > 20000:
            raise GovernanceError("proposal rationale must contain 1..20000 characters")
        if not isinstance(payload, Mapping):
            raise GovernanceError("proposal payload must be an object")
        if kind == "validator_set":
            required = {"new_validators", "fault_tolerance", "activation_height"}
            if set(payload) != required or not isinstance(payload["new_validators"], list):
                raise GovernanceError("validator_set payload must define new_validators, fault_tolerance and activation_height")
            if not payload["new_validators"]:
                raise GovernanceError("validator candidate set cannot be empty")
            candidate_ids, validator_ids = set(), set()
            for candidate in payload["new_validators"]:
                if not isinstance(candidate, Mapping) or set(candidate) != {"validator_id", "public_key", "candidate_one_id"}:
                    raise GovernanceError("each validator candidate must identify its ONE ID and public key")
                if candidate["validator_id"] in validator_ids or candidate["candidate_one_id"] in candidate_ids:
                    raise GovernanceError("duplicate validator ID or candidate ONE ID")
                validator_ids.add(candidate["validator_id"])
                candidate_ids.add(candidate["candidate_one_id"])
                identity = self.registry.get_current(candidate["candidate_one_id"])
                if not isinstance(identity, Mapping):
                    raise GovernanceError("validator candidate ONE ID is not registered")
                try:
                    verify_one_id(identity, expected_one_id=candidate["candidate_one_id"])
                    candidate_key = _public_key_from_text(candidate["public_key"])
                    controller_key = _public_key_from_text(identity["controller"]["public_key"])
                except Exception as exc:
                    raise GovernanceError("invalid validator candidate identity/key: " + str(exc)) from exc
                if raw_public_key_bytes(candidate_key) != raw_public_key_bytes(controller_key):
                    raise GovernanceError("validator candidate key must be controlled by the nominated ONE ID")
        elif kind == "constitution_amendment":
            if set(payload) != {"article_id", "current_text_hash", "proposed_text"}:
                raise GovernanceError("constitution amendment requires article_id, current_text_hash and proposed_text")
            if not all(isinstance(payload[k], str) and payload[k] for k in payload):
                raise GovernanceError("constitution amendment fields must be non-empty strings")
        elif kind == "initiative":
            normalized_payload = dict(payload)
            coauthors = normalized_payload.get("registered_coauthor_one_ids", [])
            if (not isinstance(coauthors, list)
                    or any(not isinstance(item, str) or not item for item in coauthors)
                    or len(coauthors) != len(set(coauthors))
                    or coauthors != sorted(coauthors)
                    or one_id in coauthors):
                raise GovernanceError("initiative co-authors must be unique, sorted ONE IDs distinct from the original author")
            for coauthor_one_id in coauthors:
                identity = self.registry.get_current(coauthor_one_id)
                if not isinstance(identity, Mapping):
                    raise GovernanceError("initiative co-author ONE ID is not registered at submission")
                try:
                    verify_one_id(identity, expected_one_id=coauthor_one_id)
                except Exception as exc:
                    raise GovernanceError("initiative co-author identity is invalid: " + str(exc)) from exc
            normalized_payload["registered_coauthor_one_ids"] = coauthors
            payload = normalized_payload
        created = int(time.time()) if now is None else now
        if isinstance(created, bool) or not isinstance(created, int) or created < 0:
            raise GovernanceError("invalid proposal timestamp")
        proposal_id = str(uuid.uuid4())
        body = {"protocol": "ocw-governance-proposal", "protocol_version": "0.1.0",
                "proposal_id": proposal_id, "kind": kind, "title": title.strip(),
                "rationale": rationale, "payload": dict(payload), "created_at": created}
        proposal = self._sign(body, one_id, private_key)
        with self._connect() as db:
            db.execute("INSERT INTO governance_proposals VALUES(?,?, 'discussion', ?,NULL,NULL,NULL)",
                       (proposal_id, rfc8785.dumps(proposal), created))
            db.execute("INSERT INTO governance_events VALUES(?,?,?,?,?)",
                       (str(uuid.uuid4()), proposal_id, "proposal", rfc8785.dumps(proposal), created))
        return proposal

    def add_comment(self, proposal_id: str, one_id: str, private_key: Ed25519PrivateKey,
                    text: str, now: int | None = None) -> dict[str, Any]:
        self._require_admission()
        if not isinstance(text, str) or not text.strip() or len(text) > 10000:
            raise GovernanceError("comment must contain 1..10000 characters")
        with self._connect() as db:
            row = db.execute("SELECT state FROM governance_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
            if row is None or row["state"] != "discussion":
                raise GovernanceError("discussion is not open")
        created = int(time.time()) if now is None else now
        body = {"protocol": "ocw-governance-comment", "protocol_version": "0.1.0",
                "comment_id": str(uuid.uuid4()), "proposal_id": proposal_id,
                "text": text.strip(), "created_at": created}
        comment = self._sign(body, one_id, private_key)
        self._verify_action(comment)
        with self._connect() as db:
            db.execute("INSERT INTO governance_comments VALUES(?,?,?,?)",
                       (comment["comment_id"], proposal_id, rfc8785.dumps(comment), created))
            db.execute("INSERT INTO governance_events VALUES(?,?,?,?,?)",
                       (str(uuid.uuid4()), proposal_id, "comment", rfc8785.dumps(comment), created))
        return comment

    def start_voting(self, proposal_id: str, electorate_snapshot: list[str] | None = None,
                     now: int | None = None, *,
                     census_certificate: Mapping[str, Any] | None = None,
                     checkpoint_certificate: Mapping[str, Any] | None = None) -> bool:
        """Freeze an electorate. With CIC configured, only a quorum-certified census is accepted."""
        self._require_admission()
        if self.rules_engine is not None:
            self.rules_engine.require_bootstrap_verified()
        started = int(time.time()) if now is None else now
        census_entries = None
        census_id = None
        if self.census_manager is not None:
            if census_certificate is None or checkpoint_certificate is None:
                raise GovernanceError("a quorum-certified Constitutional Identity Census is required")
            try:
                self.census_manager.verify_certificate(census_certificate, checkpoint_certificate)
                statement = census_certificate["statement"]
                if self.rules_engine is not None:
                    self.rules_engine.verify_checkpoint_ruleset(
                        statement["epoch"], statement["height"], statement["ruleset_hash"])
                    if statement["ruleset_hash"] != self.rules_engine.active_hash:
                        raise ValueError("census uses stale rules; rebuild from latest certified checkpoint")
                    active = self.rules_engine.get_by_hash(statement["ruleset_hash"])["rules"]["governance"]
                    if (self.quorum_numerator, self.quorum_denominator) != (
                        active["quorum"]["numerator"], active["quorum"]["denominator"]):
                        raise ValueError("quorum differs from active constitutional rules")
                    if (self.approval_numerator, self.approval_denominator) != (
                        active["approval"]["numerator"], active["approval"]["denominator"]):
                        raise ValueError("approval threshold differs from active constitutional rules")
                census_id = statement["census_id"]
                census_entries = self.census_manager.entries_for(census_id)
                if (len(census_entries) != statement["entry_count"]
                        or [x["one_id"] for x in census_entries] !=
                           sorted(x["one_id"] for x in census_entries)):
                    raise ValueError("stored census roster does not match certified size/order")
                from .constitutional_census import census_root
                if census_root(census_entries) != statement["census_root"]:
                    raise ValueError("stored census roster does not match certified root")
                electorate_snapshot = [entry["one_id"] for entry in census_entries]
            except Exception as exc:
                raise GovernanceError("Constitutional Identity Census verification failed: " + str(exc)) from exc
        else:
            if not self.allow_legacy_electorate:
                raise GovernanceError("a quorum-certified Constitutional Identity Census is required; legacy electorate mode is disabled")
            if not isinstance(electorate_snapshot, list) or not electorate_snapshot:
                raise GovernanceError("a non-empty verified electorate snapshot is required")
            if len(set(electorate_snapshot)) != len(electorate_snapshot):
                raise GovernanceError("electorate snapshot contains duplicate ONE IDs")
            for one_id in electorate_snapshot:
                if not isinstance(one_id, str):
                    raise GovernanceError("electorate entries must be ONE IDs")
                document = self.registry.get_current(one_id)
                if not isinstance(document, Mapping):
                    raise GovernanceError("electorate contains an unregistered ONE ID")
                try:
                    verify_one_id(document, expected_one_id=one_id)
                except Exception as exc:
                    raise GovernanceError("electorate contains an invalid ONE ID: " + str(exc)) from exc
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state FROM governance_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
            if row is None or row["state"] != "discussion":
                raise GovernanceError("proposal is not in discussion state")
            db.executemany("INSERT INTO governance_electorate VALUES(?,?)",
                           [(proposal_id, one_id) for one_id in sorted(electorate_snapshot)])
            if census_entries is not None:
                db.execute("INSERT INTO governance_census_bindings VALUES(?,?,?,?,?)",
                           (proposal_id, census_id, rfc8785.dumps(dict(census_certificate)),
                            rfc8785.dumps(dict(checkpoint_certificate)), rfc8785.dumps(census_entries)))
            db.execute("UPDATE governance_proposals SET state='voting', voting_started_at=? WHERE proposal_id=?",
                       (started, proposal_id))
            db.commit()
        return True

    def cast_vote(self, proposal_id: str, one_id: str, private_key: Ed25519PrivateKey,
                  choice: str, now: int | None = None, *, persist: bool = True) -> dict[str, Any]:
        self._require_admission()
        if self.rules_engine is not None:
            self.rules_engine.require_bootstrap_verified()
        if choice not in {"yes", "no", "abstain"}:
            raise GovernanceError("vote must be yes, no, or abstain")
        with self._connect() as db:
            row = db.execute("SELECT state,voting_started_at FROM governance_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
            if row is None or row["state"] != "voting":
                raise GovernanceError("proposal is not accepting votes")
            binding = db.execute(
                "SELECT census_certificate_json FROM governance_census_bindings WHERE proposal_id=?",
                (proposal_id,)).fetchone()
            eligible = db.execute("SELECT 1 FROM governance_electorate WHERE proposal_id=? AND one_id=?",
                                  (proposal_id, one_id)).fetchone()
            if eligible is None:
                raise GovernanceError("ONE ID is not in the frozen electorate snapshot")
            census_row = db.execute(
                "SELECT census_certificate_json,checkpoint_certificate_json FROM governance_census_bindings WHERE proposal_id=?",
                (proposal_id,)).fetchone()
        created = int(time.time()) if now is None else now
        if binding is not None and self.rules_engine is not None and persist:
            statement = json.loads(binding["census_certificate_json"])["statement"]
            duration = self.rules_engine.get_by_hash(statement["ruleset_hash"])["rules"]["governance"]["vote_duration_seconds"]
            started = row["voting_started_at"]
            if started is None or created < started or created > started + duration:
                raise GovernanceError("vote is outside the constitutional voting window")
        body = {"protocol": "ocw-governance-ballot", "protocol_version": "0.1.0",
                "proposal_id": proposal_id, "choice": choice, "cast_at": created}
        if census_row is not None:
            if self.census_manager is None:
                raise GovernanceError("this node cannot verify the proposal's Constitutional Identity Census")
            binding_certificate = json.loads(census_row["census_certificate_json"])
            binding_checkpoint = json.loads(census_row["checkpoint_certificate_json"])
            try:
                membership = self.census_manager.proof_for(
                    binding_certificate["statement"]["census_id"], one_id)
                self.census_manager.verify_member(
                    membership["entry"], membership["proof"],
                    binding_certificate, binding_checkpoint)
                body["census_id"] = binding_certificate["statement"]["census_id"]
                body["census_root"] = binding_certificate["statement"]["census_root"]
                body["census_proof"] = membership
            except Exception as exc:
                raise GovernanceError("ballot lacks valid certified census membership: " + str(exc)) from exc
        elif self.census_manager is not None:
            raise GovernanceError("certified census binding is missing from this proposal")
        ballot = self._sign(body, one_id, private_key)
        self._verify_action(ballot)
        if not isinstance(persist, bool):
            raise GovernanceError("persist must be boolean")
        if persist:
            try:
                with self._connect() as db:
                    db.execute("INSERT INTO governance_ballots VALUES(?,?,?,?)",
                               (proposal_id, one_id, rfc8785.dumps(ballot), created))
                    db.execute("INSERT INTO governance_events VALUES(?,?,?,?,?)",
                               (str(uuid.uuid4()), proposal_id, "ballot", rfc8785.dumps(ballot), created))
            except sqlite3.IntegrityError as exc:
                raise GovernanceError("this ONE ID has already voted in this proposal") from exc
        return ballot

    def prepare_consensus_vote(self, proposal_id: str, one_id: str,
                               private_key: Ed25519PrivateKey, choice: str,
                               now: int | None = None) -> dict[str, Any]:
        """Create a signed ballot without admitting it locally before BFT finality."""
        return self.cast_vote(proposal_id, one_id, private_key, choice, now, persist=False)

    def close_voting(self, proposal_id: str, now: int | None = None, *,
                     consensus_finalized: bool = False) -> dict[str, Any]:
        self._require_admission()
        if self.rules_engine is not None:
            self.rules_engine.require_bootstrap_verified()
        closed = int(time.time()) if now is None else now
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state,proposal_json,voting_started_at FROM governance_proposals WHERE proposal_id=?",
                             (proposal_id,)).fetchone()
            if row is None or row["state"] != "voting":
                raise GovernanceError("proposal is not in voting state")
            electorate = [x["one_id"] for x in db.execute(
                "SELECT one_id FROM governance_electorate WHERE proposal_id=? ORDER BY one_id", (proposal_id,))]
            census_binding = db.execute(
                "SELECT census_id,census_certificate_json FROM governance_census_bindings WHERE proposal_id=?",
                (proposal_id,)).fetchone()
            electorate_size = len(electorate)
            if census_binding is not None:
                census_statement = json.loads(census_binding["census_certificate_json"])["statement"]
                electorate_size = census_statement["entry_count"]
                if self.rules_engine is not None and not consensus_finalized:
                    duration = self.rules_engine.get_by_hash(census_statement["ruleset_hash"])["rules"]["governance"]["vote_duration_seconds"]
                    if (row["voting_started_at"] is None or closed < row["voting_started_at"]
                            or closed - row["voting_started_at"] < duration):
                        raise GovernanceError("constitutional voting period has not elapsed")
                elif consensus_finalized and row["voting_started_at"] is None:
                    raise GovernanceError("consensus voting start anchor is missing")
            if electorate_size < 1:
                raise GovernanceError("proposal has no frozen electorate snapshot")
            ballots = [json.loads(x["ballot_json"]) for x in db.execute(
                "SELECT ballot_json FROM governance_ballots WHERE proposal_id=? ORDER BY one_id", (proposal_id,))]
            for ballot in ballots:
                self._verify_action(ballot)
                if ballot["signer_one_id"] not in set(electorate):
                    raise GovernanceError("ballot signer is outside the frozen electorate")
            yes = sum(x["choice"] == "yes" for x in ballots)
            no = sum(x["choice"] == "no" for x in ballots)
            abstain = sum(x["choice"] == "abstain" for x in ballots)
            cast = len(ballots)
            quorum_numerator, quorum_denominator = self.quorum_numerator, self.quorum_denominator
            approval_numerator, approval_denominator = self.approval_numerator, self.approval_denominator
            proposal = json.loads(row["proposal_json"])
            if census_binding is not None and self.rules_engine is not None:
                pinned = self.rules_engine.get_by_hash(census_statement["ruleset_hash"])["rules"]["governance"]
                quorum_numerator, quorum_denominator = pinned["quorum"]["numerator"], pinned["quorum"]["denominator"]
                if proposal["kind"] == "constitution_amendment":
                    approval_numerator, approval_denominator = pinned["amendment_approval"]["numerator"], pinned["amendment_approval"]["denominator"]
                else:
                    approval_numerator, approval_denominator = pinned["approval"]["numerator"], pinned["approval"]["denominator"]
            quorum_met = cast * quorum_denominator >= electorate_size * quorum_numerator
            approval_met = (yes + no > 0 and
                            yes * approval_denominator > (yes + no) * approval_numerator)
            state = "accepted" if quorum_met and approval_met else "rejected"
            decision = {"protocol": "ocw-governance-decision", "protocol_version": "0.1.0",
                        "proposal_id": proposal_id, "proposal_hash": _digest(json.loads(row["proposal_json"])),
                        "electorate_size": electorate_size, "electorate_snapshot_hash": (_digest(electorate) if census_binding is None else census_statement["census_root"]),
                        "ballots_cast": cast,
                        "yes": yes, "no": no, "abstain": abstain,
                        "quorum_met": quorum_met, "approval_met": approval_met,
                        "quorum_ratio": [quorum_numerator, quorum_denominator],
                        "approval_ratio": [approval_numerator, approval_denominator],
                        "state": state, "closed_at": closed}
            if census_binding is not None:
                decision.update({"census_id": census_statement["census_id"],
                                 "census_root": census_statement["census_root"],
                                 "census_epoch": census_statement["epoch"],
                                 "census_height": census_statement["height"],
                                 "census_ruleset_hash": census_statement["ruleset_hash"]})
            db.execute("UPDATE governance_proposals SET state=?,closed_at=?,decision_json=? WHERE proposal_id=?",
                       (state, closed, rfc8785.dumps(decision), proposal_id))
            db.execute("INSERT INTO governance_events VALUES(?,?,?,?,?)",
                       (str(uuid.uuid4()), proposal_id, "decision", rfc8785.dumps(decision), closed))
            db.commit()
        return decision

    def create_validator_transition(self, proposal_id: str, from_set,
                                    old_private_keys: Mapping[str, Ed25519PrivateKey],
                                    new_private_keys: Mapping[str, Ed25519PrivateKey]) -> dict[str, Any]:
        """Build the cryptographic epoch certificate for an already ratified candidate set."""
        self._require_admission()
        from .epoch_transition import build_transition, approve_transition
        bundle = self.get_proposal(proposal_id)
        if bundle is None or bundle["state"] != "accepted" or "decision" not in bundle:
            raise GovernanceError("validator-set proposal must be accepted before transition creation")
        proposal = bundle["proposal"]
        if proposal["kind"] != "validator_set":
            raise GovernanceError("proposal is not a validator-set change")
        payload = proposal["payload"]
        nominated = {item["validator_id"]: item for item in payload["new_validators"]}
        if set(nominated) != set(new_private_keys):
            raise GovernanceError("new validator private keys do not match the ratified candidate IDs")
        new_public = {}
        for validator_id, private_key in new_private_keys.items():
            item = nominated[validator_id]
            public_key = _public_key_from_text(item["public_key"])
            if raw_public_key_bytes(public_key) != raw_public_key_bytes(private_key.public_key()):
                raise GovernanceError("new validator private key does not match the ratified candidate")
            new_public[validator_id] = public_key
        transition = build_transition(from_set, new_public, payload["fault_tolerance"],
                                      payload["activation_height"])
        self.verify_governed_validator_transition(bundle, transition)
        certificate = approve_transition(transition, old_private_keys, new_private_keys)
        return {"governance_bundle": bundle, "transition": transition,
                "transition_certificate": certificate}

    def verify_governed_validator_transition(self, bundle: Mapping[str, Any],
                                             transition: Mapping[str, Any]) -> bool:
        """Verify that an accepted constitutional vote authorizes this exact validator set."""
        self.import_proposal_bundle(bundle)
        proposal_id = bundle["proposal"]["proposal_id"]
        current = self.get_proposal(proposal_id)
        if current is None or current["state"] != "accepted" or "decision" not in current:
            raise GovernanceError("validator transition requires an accepted governance decision")
        proposal = current["proposal"]
        if proposal["kind"] != "validator_set":
            raise GovernanceError("governance proposal is not a validator-set change")
        payload = proposal["payload"]
        if self.rules_engine is not None:
            rules_hash = self.rules_engine.hash_at(
                transition["from_epoch"], max(0, transition["activation_height"] - 1))
            validator_rules = self.rules_engine.get_by_hash(rules_hash)["rules"]["validators"]
            if len(payload["new_validators"]) < validator_rules["minimum_count"]:
                raise GovernanceError("validator set is below the active constitutional minimum")
            if transition.get("to_epoch") != transition.get("from_epoch") + validator_rules["epoch_step"]:
                raise GovernanceError("validator transition violates the active constitutional epoch step")
        proposed_members = sorted(
            [{"validator_id": x["validator_id"], "public_key": x["public_key"]}
             for x in payload["new_validators"]], key=lambda x: x["validator_id"])
        if (proposed_members != transition.get("new_validators")
                or payload["fault_tolerance"] != transition.get("new_fault_tolerance")
                or payload["activation_height"] != transition.get("activation_height")):
            raise GovernanceError("transition does not exactly match the ratified validator proposal")
        return True

    def get_proposal(self, proposal_id: str) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute("SELECT * FROM governance_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
            if row is None:
                return None
            proposal = json.loads(row["proposal_json"])
            comments = [json.loads(x["comment_json"]) for x in db.execute(
                "SELECT comment_json FROM governance_comments WHERE proposal_id=? ORDER BY created_at,comment_id",
                (proposal_id,))]
            ballots = [json.loads(x["ballot_json"]) for x in db.execute(
                "SELECT ballot_json FROM governance_ballots WHERE proposal_id=? ORDER BY one_id",
                (proposal_id,))]
            electorate = [x["one_id"] for x in db.execute(
                "SELECT one_id FROM governance_electorate WHERE proposal_id=? ORDER BY one_id", (proposal_id,))]
            result = {"proposal": proposal, "state": row["state"], "comments": comments,
                      "ballots": ballots, "electorate_snapshot": electorate}
            census_binding = db.execute(
                "SELECT census_id,census_certificate_json,checkpoint_certificate_json,census_entries_json FROM governance_census_bindings WHERE proposal_id=?",
                (proposal_id,)).fetchone()
            if census_binding is not None:
                result["census"] = {
                    "census_id": census_binding["census_id"],
                    "certificate": json.loads(census_binding["census_certificate_json"]),
                    "checkpoint_certificate": json.loads(census_binding["checkpoint_certificate_json"]),
                    "entries": json.loads(census_binding["census_entries_json"]),
                }
            if row["decision_json"] is not None:
                result["decision"] = json.loads(row["decision_json"])
            return result

    def export_proposals(self, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise GovernanceError("limit must be between 1 and 100")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise GovernanceError("offset must be a non-negative integer")
        with self._connect() as db:
            ids = [x["proposal_id"] for x in db.execute(
                "SELECT proposal_id FROM governance_proposals ORDER BY created_at,proposal_id LIMIT ? OFFSET ?",
                (limit, offset))]
        return [self.get_proposal(pid) for pid in ids]

    def proposal_count(self) -> int:
        with self._connect() as db:
            return db.execute("SELECT COUNT(*) FROM governance_proposals").fetchone()[0]

    def state_hash(self) -> str:
        """Deterministic commitment to all locally exported proposal bundles."""
        digest = hashlib.sha256(b"OCW-GOVERNANCE-STATE-V1\\n")
        with self._connect() as db:
            ids = [row["proposal_id"] for row in db.execute(
                "SELECT proposal_id FROM governance_proposals ORDER BY proposal_id")]
        for proposal_id in ids:
            bundle = self.get_proposal(proposal_id)
            digest.update(rfc8785.dumps(bundle))
            digest.update(b"\\n")
        return digest.hexdigest()

    def import_proposal_bundle(self, bundle: Mapping[str, Any]) -> bool:
        if not isinstance(bundle, Mapping) or set(bundle) - {"proposal", "state", "comments", "ballots", "decision", "electorate_snapshot", "census"}:
            raise GovernanceError("malformed governance bundle")
        proposal = bundle.get("proposal")
        if not isinstance(proposal, Mapping) or proposal.get("protocol") != "ocw-governance-proposal":
            raise GovernanceError("invalid governance proposal bundle")
        self._verify_action(proposal)
        if proposal.get("kind") not in PROPOSAL_KINDS:
            raise GovernanceError("unknown proposal kind")
        if proposal.get("kind") == "initiative":
            initiative_payload = proposal.get("payload")
            if not isinstance(initiative_payload, Mapping):
                raise GovernanceError("initiative payload must be an object")
            coauthors = initiative_payload.get("registered_coauthor_one_ids")
            author_one_id = proposal.get("signer_one_id")
            if (not isinstance(coauthors, list)
                    or any(not isinstance(item, str) or not item for item in coauthors)
                    or len(coauthors) != len(set(coauthors))
                    or coauthors != sorted(coauthors)
                    or author_one_id in coauthors):
                raise GovernanceError("initiative submission-time co-author record is invalid")
            for coauthor_one_id in coauthors:
                identity = self.registry.get_current(coauthor_one_id)
                if not isinstance(identity, Mapping):
                    raise GovernanceError("initiative co-author ONE ID is not registered")
                try:
                    verify_one_id(identity, expected_one_id=coauthor_one_id)
                except Exception as exc:
                    raise GovernanceError("initiative co-author identity is invalid: " + str(exc)) from exc
        pid = proposal.get("proposal_id")
        if not isinstance(pid, str):
            raise GovernanceError("invalid proposal ID")
        bundle_state = bundle.get("state", "discussion")
        if bundle_state not in STATES:
            raise GovernanceError("invalid governance bundle state")
        electorate = bundle.get("electorate_snapshot", [])
        if not isinstance(electorate, list) or len(set(electorate)) != len(electorate):
            raise GovernanceError("bundle must include a unique electorate snapshot")
        census_bundle = bundle.get("census")
        if census_bundle is not None:
            if self.census_manager is None:
                raise GovernanceError("cannot import census-governed proposal without a configured census verifier")
            if not isinstance(census_bundle, Mapping) or set(census_bundle) != {
                "census_id", "certificate", "checkpoint_certificate", "entries"
            }:
                raise GovernanceError("malformed proposal census attachment")
            try:
                self.census_manager.store(
                    census_bundle["certificate"], census_bundle["entries"],
                    census_bundle["checkpoint_certificate"])
                statement = census_bundle["certificate"]["statement"]
                if (statement["census_id"] != census_bundle["census_id"]
                        or [x["one_id"] for x in census_bundle["entries"]] != sorted(electorate)):
                    raise ValueError("census roster does not match the proposal electorate")
            except Exception as exc:
                raise GovernanceError("proposal census certificate/roster rejected: " + str(exc)) from exc
        elif bundle_state != "discussion" and not self.allow_legacy_electorate:
            raise GovernanceError("certified census attachment is required for voting-stage bundles")
        if not electorate and (bundle_state != "discussion" or bundle.get("ballots") or bundle.get("decision")):
            raise GovernanceError("only a discussion-stage proposal may have an empty electorate")
        with self._connect() as db:
            existing = db.execute("SELECT proposal_json FROM governance_proposals WHERE proposal_id=?", (pid,)).fetchone()
            if existing and json.loads(existing["proposal_json"]) != dict(proposal):
                raise GovernanceError("conflicting proposal ID")
            if not existing:
                db.execute("INSERT INTO governance_proposals VALUES(?,?,?, ?,NULL,NULL,NULL)",
                           (pid, rfc8785.dumps(dict(proposal)), bundle_state, proposal["created_at"]))
        with self._connect() as db:
            if bundle_state == "voting":
                db.execute("UPDATE governance_proposals SET state='voting' WHERE proposal_id=? AND state='discussion'", (pid,))
        for comment in bundle.get("comments", []):
            self._verify_action(comment)
            if (comment.get("protocol") != "ocw-governance-comment"
                    or comment.get("protocol_version") != "0.1.0"
                    or not isinstance(comment.get("text"), str)):
                raise GovernanceError("malformed governance comment")
            if comment.get("proposal_id") != pid:
                raise GovernanceError("comment references another proposal")
            with self._connect() as db:
                db.execute("INSERT OR IGNORE INTO governance_comments VALUES(?,?,?,?)",
                           (comment["comment_id"], pid, rfc8785.dumps(comment), comment["created_at"]))
        for one_id in electorate:
            document = self.registry.get_current(one_id)
            if not isinstance(document, Mapping):
                raise GovernanceError("bundle electorate contains an unknown ONE ID")
            verify_one_id(document, expected_one_id=one_id)
        with self._connect() as db:
            db.executemany("INSERT OR IGNORE INTO governance_electorate VALUES(?,?)",
                           [(pid, one_id) for one_id in electorate])
            if census_bundle is not None:
                db.execute("INSERT OR REPLACE INTO governance_census_bindings VALUES(?,?,?,?,?)",
                           (pid, census_bundle["census_id"],
                            rfc8785.dumps(census_bundle["certificate"]),
                            rfc8785.dumps(census_bundle["checkpoint_certificate"]),
                            rfc8785.dumps(census_bundle["entries"])))
        for ballot in bundle.get("ballots", []):
            self._verify_action(ballot)
            if (ballot.get("protocol") != "ocw-governance-ballot"
                    or ballot.get("protocol_version") != "0.1.0"
                    or ballot.get("choice") not in {"yes", "no", "abstain"}):
                raise GovernanceError("malformed governance ballot")
            if ballot.get("signer_one_id") not in set(electorate):
                raise GovernanceError("ballot signer is outside the electorate snapshot")
            if census_bundle is not None:
                try:
                    proof_bundle = ballot.get("census_proof")
                    if (ballot.get("census_id") != census_bundle["census_id"]
                            or ballot.get("census_root") != census_bundle["certificate"]["statement"]["census_root"]
                            or not isinstance(proof_bundle, Mapping)):
                        raise ValueError("ballot does not bind the proposal census")
                    self.census_manager.verify_member(
                        proof_bundle["entry"], proof_bundle["proof"],
                        census_bundle["certificate"], census_bundle["checkpoint_certificate"])
                    if proof_bundle["entry"]["one_id"] != ballot["signer_one_id"]:
                        raise ValueError("proof belongs to another ONE ID")
                except Exception as exc:
                    raise GovernanceError("ballot census membership proof rejected: " + str(exc)) from exc
            elif self.census_manager is not None and bundle_state != "discussion":
                raise GovernanceError("ballot is missing a certified census proof")
            if ballot.get("proposal_id") != pid:
                raise GovernanceError("ballot references another proposal")
            with self._connect() as db:
                row = db.execute("SELECT ballot_json FROM governance_ballots WHERE proposal_id=? AND one_id=?",
                                 (pid, ballot["signer_one_id"])).fetchone()
                if row and json.loads(row["ballot_json"]) != dict(ballot):
                    raise GovernanceError("conflicting ballot for ONE ID")
                db.execute("INSERT OR IGNORE INTO governance_ballots VALUES(?,?,?,?)",
                           (pid, ballot["signer_one_id"], rfc8785.dumps(ballot), ballot["cast_at"]))
        decision = bundle.get("decision")
        if decision is not None:
            if decision.get("proposal_id") != pid or decision.get("proposal_hash") != _digest(dict(proposal)):
                raise GovernanceError("decision does not bind this proposal")
            if census_bundle is not None:
                census_statement = census_bundle["certificate"]["statement"]
                expected_census_fields = {
                    "census_id": census_statement["census_id"],
                    "census_root": census_statement["census_root"],
                    "census_epoch": census_statement["epoch"],
                    "census_height": census_statement["height"],
                    "census_ruleset_hash": census_statement["ruleset_hash"],
                }
                if any(decision.get(key) != value for key, value in expected_census_fields.items()):
                    raise GovernanceError("decision does not bind the certified census")
            ballots = bundle.get("ballots", [])
            yes = sum(x.get("choice") == "yes" for x in ballots)
            no = sum(x.get("choice") == "no" for x in ballots)
            abstain = sum(x.get("choice") == "abstain" for x in ballots)
            cast = len(ballots)
            expected_electorate_hash = (_digest(sorted(electorate)) if census_bundle is None
                                        else census_bundle["certificate"]["statement"]["census_root"])
            expected_electorate_size = (len(electorate) if census_bundle is None
                                        else census_bundle["certificate"]["statement"]["entry_count"])
            quorum_ratio = [self.quorum_numerator, self.quorum_denominator]
            approval_ratio = [self.approval_numerator, self.approval_denominator]
            if census_bundle is not None and self.rules_engine is not None:
                try:
                    pinned = self.rules_engine.get_by_hash(
                        census_bundle["certificate"]["statement"]["ruleset_hash"])["rules"]["governance"]
                    quorum_ratio = [pinned["quorum"]["numerator"], pinned["quorum"]["denominator"]]
                    if proposal["kind"] == "constitution_amendment":
                        approval_ratio = [pinned["amendment_approval"]["numerator"], pinned["amendment_approval"]["denominator"]]
                    else:
                        approval_ratio = [pinned["approval"]["numerator"], pinned["approval"]["denominator"]]
                except Exception as exc:
                    raise GovernanceError("proposal references an unknown constitutional ruleset: " + str(exc)) from exc
            if (decision.get("electorate_size") != expected_electorate_size
                    or decision.get("electorate_snapshot_hash") != expected_electorate_hash
                    or decision.get("ballots_cast") != cast
                    or (decision.get("yes"), decision.get("no"), decision.get("abstain")) != (yes, no, abstain)
                    or decision.get("quorum_ratio") != quorum_ratio
                    or decision.get("approval_ratio") != approval_ratio):
                raise GovernanceError("decision tally or electorate commitment does not verify")
            quorum_met = cast * quorum_ratio[1] >= expected_electorate_size * quorum_ratio[0]
            approval_met = yes + no > 0 and yes * approval_ratio[1] > (yes + no) * approval_ratio[0]
            expected_state = "accepted" if quorum_met and approval_met else "rejected"
            if decision.get("quorum_met") != quorum_met or decision.get("approval_met") != approval_met or decision.get("state") != expected_state:
                raise GovernanceError("decision result does not follow the configured constitutional thresholds")
            if decision.get("state") not in {"accepted", "rejected"}:
                raise GovernanceError("invalid decision state")
            with self._connect() as db:
                current = db.execute("SELECT state FROM governance_proposals WHERE proposal_id=?", (pid,)).fetchone()
                if current["state"] in {"accepted", "rejected"} and current["state"] != decision["state"]:
                    raise GovernanceError("conflicting final governance decision")
                db.execute("UPDATE governance_proposals SET state=?,closed_at=?,decision_json=? WHERE proposal_id=?",
                           (decision["state"], decision["closed_at"], rfc8785.dumps(dict(decision)), pid))
        return not bool(existing)
