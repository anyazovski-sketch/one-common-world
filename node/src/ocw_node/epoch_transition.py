"""Quorum-authorized validator-set epoch transitions.

The genesis ValidatorSet is a local trust anchor. Every later set is accepted only
through a certificate signed by the previous set and proof-of-possession by each
new validator key. This does not decide who is democratically eligible to validate.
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
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .consensus import ConsensusError, ValidatorSet
from .crypto import raw_public_key_bytes

TRANSITION_DOMAIN = b"OCW-EPOCH-TRANSITION-V1\\n"
OLD_VOTE_DOMAIN = b"OCW-EPOCH-OLD-SET-APPROVAL-V1\\n"
NEW_POP_DOMAIN = b"OCW-EPOCH-NEW-KEY-POP-V1\\n"
ZERO_HASH = "0" * 64


class EpochTransitionError(ValueError):
    """Invalid or unauthorized validator-set epoch transition."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: Any) -> bytes:
    if not isinstance(value, str):
        raise EpochTransitionError("key/signature encoding must be a string")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise EpochTransitionError("invalid base64url encoding") from exc
    if _b64e(raw) != value:
        raise EpochTransitionError("non-canonical base64url encoding")
    return raw


def validator_set_hash(members: ValidatorSet) -> str:
    entries = [{"validator_id": name, "public_key": _b64e(raw_public_key_bytes(key))}
               for name, key in sorted(members.validators.items())]
    statement = {"epoch": members.epoch, "fault_tolerance": members.fault_tolerance,
                 "validators": entries}
    return hashlib.sha256(rfc8785.dumps(statement)).hexdigest()


def _transition_statement(transition: Mapping[str, Any]) -> dict[str, Any]:
    required = {"protocol", "protocol_version", "from_epoch", "to_epoch",
                "activation_height", "previous_transition_hash", "old_set_hash",
                "new_set_hash", "new_fault_tolerance", "new_validators"}
    if not isinstance(transition, Mapping) or set(transition) != required:
        raise EpochTransitionError("malformed epoch transition")
    if transition["protocol"] != "ocw-epoch-transition" or transition["protocol_version"] != "0.1.0":
        raise EpochTransitionError("unsupported epoch transition protocol")
    for field in ("from_epoch", "to_epoch", "activation_height", "new_fault_tolerance"):
        value = transition[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise EpochTransitionError(field + " must be a non-negative integer")
    if transition["to_epoch"] != transition["from_epoch"] + 1:
        raise EpochTransitionError("epoch transitions must advance exactly one epoch")
    for field in ("previous_transition_hash", "old_set_hash", "new_set_hash"):
        value = transition[field]
        if not isinstance(value, str) or len(value) != 64:
            raise EpochTransitionError("invalid " + field)
        try:
            raw = bytes.fromhex(value)
        except ValueError as exc:
            raise EpochTransitionError("invalid " + field) from exc
        if len(raw) != 32 or value != value.lower():
            raise EpochTransitionError("invalid " + field)
    validators = transition["new_validators"]
    if not isinstance(validators, list) or not validators:
        raise EpochTransitionError("new validator set must not be empty")
    ids = []
    keys = []
    for entry in validators:
        if not isinstance(entry, Mapping) or set(entry) != {"validator_id", "public_key"}:
            raise EpochTransitionError("malformed new validator entry")
        name = entry["validator_id"]
        if not isinstance(name, str) or not name or not name.isascii():
            raise EpochTransitionError("invalid new validator_id")
        key = _b64d(entry["public_key"])
        if len(key) != 32:
            raise EpochTransitionError("Ed25519 public keys must be 32 bytes")
        ids.append(name)
        keys.append(key)
    if ids != sorted(ids) or len(set(ids)) != len(ids) or len(set(keys)) != len(keys):
        raise EpochTransitionError("new validators must be uniquely sorted by ID and key")
    try:
        candidate = ValidatorSet(
            transition["to_epoch"],
            {entry["validator_id"]: Ed25519PublicKey.from_public_bytes(_b64d(entry["public_key"]))
             for entry in validators},
            transition["new_fault_tolerance"],
        )
    except (ConsensusError, ValueError) as exc:
        raise EpochTransitionError("invalid new validator set: " + str(exc)) from exc
    if validator_set_hash(candidate) != transition["new_set_hash"]:
        raise EpochTransitionError("new validator-set hash mismatch")
    return dict(transition)


def transition_hash(transition: Mapping[str, Any]) -> str:
    statement = _transition_statement(transition)
    return hashlib.sha256(TRANSITION_DOMAIN + rfc8785.dumps(statement)).hexdigest()


def build_transition(from_set: ValidatorSet, new_keys: Mapping[str, Ed25519PublicKey],
                     new_fault_tolerance: int, activation_height: int,
                     previous_transition_hash: str = ZERO_HASH) -> dict[str, Any]:
    if isinstance(activation_height, bool) or not isinstance(activation_height, int) or activation_height < 1:
        raise EpochTransitionError("activation_height must be a positive integer")
    if not isinstance(previous_transition_hash, str) or len(previous_transition_hash) != 64:
        raise EpochTransitionError("invalid previous transition hash")
    new_set = ValidatorSet(from_set.epoch + 1, new_keys, new_fault_tolerance)
    entries = [{"validator_id": name, "public_key": _b64e(raw_public_key_bytes(key))}
               for name, key in sorted(new_set.validators.items())]
    transition = {
        "protocol": "ocw-epoch-transition", "protocol_version": "0.1.0",
        "from_epoch": from_set.epoch, "to_epoch": new_set.epoch,
        "activation_height": activation_height,
        "previous_transition_hash": previous_transition_hash,
        "old_set_hash": validator_set_hash(from_set),
        "new_set_hash": validator_set_hash(new_set),
        "new_fault_tolerance": new_fault_tolerance,
        "new_validators": entries,
    }
    _transition_statement(transition)
    return transition


def approve_transition(transition: Mapping[str, Any], old_private_keys: Mapping[str, Ed25519PrivateKey],
                       new_private_keys: Mapping[str, Ed25519PrivateKey]) -> dict[str, Any]:
    digest = transition_hash(transition)
    old_votes = []
    for name, key in sorted(old_private_keys.items()):
        unsigned = {"transition_hash": digest, "validator_id": name}
        old_votes.append({**unsigned, "signature": _b64e(key.sign(OLD_VOTE_DOMAIN + rfc8785.dumps(unsigned)))})
    new_proofs = []
    for name, key in sorted(new_private_keys.items()):
        unsigned = {"transition_hash": digest, "validator_id": name}
        new_proofs.append({**unsigned, "signature": _b64e(key.sign(NEW_POP_DOMAIN + rfc8785.dumps(unsigned)))})
    return {"protocol": "ocw-epoch-transition-certificate", "protocol_version": "0.1.0",
            "transition": dict(transition), "old_votes": old_votes, "new_key_proofs": new_proofs}


def _verify_signatures(items: Any, domain: bytes, digest: str,
                       keys: Mapping[str, Ed25519PublicKey], threshold: int,
                       label: str) -> set[str]:
    if not isinstance(items, list):
        raise EpochTransitionError(label + " must be a list")
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, Mapping) or set(item) != {"transition_hash", "validator_id", "signature"}:
            raise EpochTransitionError("malformed " + label + " entry")
        name = item["validator_id"]
        if name not in keys or name in seen or item["transition_hash"] != digest:
            raise EpochTransitionError("unknown, duplicate, or mismatched signer in " + label)
        signature = _b64d(item["signature"])
        if len(signature) != 64:
            raise EpochTransitionError("invalid signature length in " + label)
        unsigned = {"transition_hash": digest, "validator_id": name}
        try:
            keys[name].verify(signature, domain + rfc8785.dumps(unsigned))
        except InvalidSignature as exc:
            raise EpochTransitionError("invalid signature in " + label) from exc
        seen.add(name)
    if len(seen) < threshold:
        raise EpochTransitionError(label + " is below required threshold")
    return seen


class EpochTransitionStore:
    """Persistent, sequential epoch chain rooted in an explicitly trusted genesis set."""

    def __init__(self, database: str | Path, genesis_set: ValidatorSet):
        self.database = str(database)
        self.genesis_set = genesis_set
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS epoch_transitions (
                to_epoch INTEGER PRIMARY KEY, activation_height INTEGER NOT NULL,
                transition_hash TEXT NOT NULL UNIQUE, certificate_json BLOB NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS epoch_commit_anchors (
                to_epoch INTEGER PRIMARY KEY, anchor_epoch INTEGER NOT NULL,
                anchor_height INTEGER NOT NULL, certificate_json BLOB NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS epoch_governance_authorizations (
                to_epoch INTEGER PRIMARY KEY, bundle_json BLOB NOT NULL)""")
        self._load_chain()

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    def _load_chain(self) -> list[dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute("SELECT certificate_json FROM epoch_transitions ORDER BY to_epoch").fetchall()
        chain = []
        current = self.genesis_set
        previous = ZERO_HASH
        last_height = 0
        for row in rows:
            certificate = json.loads(row["certificate_json"])
            self._verify_against(certificate, current, previous, last_height)
            transition = certificate["transition"]
            current = self._set_from_transition(transition)
            previous = transition_hash(transition)
            last_height = transition["activation_height"]
            chain.append(certificate)
        return chain

    @staticmethod
    def _set_from_transition(transition: Mapping[str, Any]) -> ValidatorSet:
        return ValidatorSet(transition["to_epoch"],
            {entry["validator_id"]: Ed25519PublicKey.from_public_bytes(_b64d(entry["public_key"]))
             for entry in transition["new_validators"]},
            transition["new_fault_tolerance"])

    def _verify_against(self, certificate: Mapping[str, Any], old_set: ValidatorSet,
                        previous_hash: str, last_height: int) -> bool:
        if not isinstance(certificate, Mapping) or set(certificate) != {
            "protocol", "protocol_version", "transition", "old_votes", "new_key_proofs"
        }:
            raise EpochTransitionError("malformed epoch transition certificate")
        if certificate["protocol"] != "ocw-epoch-transition-certificate" or certificate["protocol_version"] != "0.1.0":
            raise EpochTransitionError("unsupported epoch transition certificate")
        transition = _transition_statement(certificate["transition"])
        if transition["from_epoch"] != old_set.epoch:
            raise EpochTransitionError("transition does not extend the current epoch")
        if transition["old_set_hash"] != validator_set_hash(old_set):
            raise EpochTransitionError("old validator-set hash mismatch")
        if transition["previous_transition_hash"] != previous_hash:
            raise EpochTransitionError("transition chain hash mismatch")
        if transition["activation_height"] <= last_height:
            raise EpochTransitionError("activation heights must increase strictly")
        digest = transition_hash(transition)
        _verify_signatures(certificate["old_votes"], OLD_VOTE_DOMAIN, digest,
                           old_set.validators, old_set.quorum_size, "old-set approvals")
        new_set = self._set_from_transition(transition)
        _verify_signatures(certificate["new_key_proofs"], NEW_POP_DOMAIN, digest,
                           new_set.validators, len(new_set.validators), "new-key proofs")
        return True

    def add(self, certificate: Mapping[str, Any]) -> bool:
        if not isinstance(certificate, Mapping) or not isinstance(certificate.get("transition"), Mapping):
            raise EpochTransitionError("malformed epoch transition certificate")
        transition = _transition_statement(certificate["transition"])
        digest = transition_hash(transition)
        # Exact replay is idempotent even after later epochs have been accepted.
        with self._connect() as db:
            row = db.execute("SELECT transition_hash FROM epoch_transitions WHERE to_epoch=?",
                             (transition["to_epoch"],)).fetchone()
            if row:
                if row["transition_hash"] == digest:
                    return False
                raise EpochTransitionError("conflicting transition already stored for this epoch")
        chain = self._load_chain()
        current = self.genesis_set if not chain else self._set_from_transition(chain[-1]["transition"])
        previous = ZERO_HASH if not chain else transition_hash(chain[-1]["transition"])
        last_height = 0 if not chain else chain[-1]["transition"]["activation_height"]
        self._verify_against(certificate, current, previous, last_height)
        encoded = rfc8785.dumps(dict(certificate))
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT transition_hash FROM epoch_transitions WHERE to_epoch=?",
                             (transition["to_epoch"],)).fetchone()
            if row:
                if row["transition_hash"] != digest:
                    raise EpochTransitionError("conflicting transition already stored for this epoch")
                db.commit()
                return False
            db.execute("INSERT INTO epoch_transitions VALUES(?,?,?,?)",
                       (transition["to_epoch"], transition["activation_height"], digest, encoded.decode("utf-8")))
            db.commit()
        return True

    def validator_set_for(self, height: int) -> ValidatorSet:
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise EpochTransitionError("height must be a non-negative integer")
        chain = self._load_chain()
        current = self.genesis_set
        for certificate in chain:
            transition = certificate["transition"]
            if height < transition["activation_height"]:
                break
            current = self._set_from_transition(transition)
        return current

    def validator_set_for_epoch(self, epoch: int) -> ValidatorSet:
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < self.genesis_set.epoch:
            raise EpochTransitionError("unknown validator epoch")
        if epoch == self.genesis_set.epoch:
            return self.genesis_set
        chain = self._load_chain()
        index = epoch - self.genesis_set.epoch - 1
        if index < 0 or index >= len(chain):
            raise EpochTransitionError("validator epoch history is incomplete")
        current = self.genesis_set
        for certificate in chain[:index + 1]:
            transition = certificate["transition"]
            if transition["from_epoch"] != current.epoch:
                raise EpochTransitionError("validator epoch history is not contiguous")
            anchor = self.get_commit_anchor(transition["to_epoch"])
            if anchor is None:
                raise EpochTransitionError("validator epoch transition is missing its old-set BFT commit anchor")
            from .commit_sync import verify_commit_certificate_for_members
            try:
                verify_commit_certificate_for_members(anchor, current)
            except Exception as exc:
                raise EpochTransitionError("invalid historical validator epoch commit anchor: " + str(exc)) from exc
            if (anchor.get("height") != transition["activation_height"] - 1
                    or anchor.get("value") != {
                        "operation": "validator.epoch_transition",
                        "transition_hash": transition_hash(transition)}):
                raise EpochTransitionError("historical validator epoch anchor does not bind its transition")
            current = self._set_from_transition(transition)
        if current.epoch != epoch:
            raise EpochTransitionError("validator epoch history is not contiguous")
        return current

    @property
    def latest_set(self) -> ValidatorSet:
        chain = self._load_chain()
        return self.genesis_set if not chain else self._set_from_transition(chain[-1]["transition"])

    def record_commit_anchor(self, to_epoch: int, certificate: Mapping[str, Any],
                             members: ValidatorSet) -> bool:
        chain = self._load_chain()
        index = to_epoch - self.genesis_set.epoch - 1
        if isinstance(to_epoch, bool) or not isinstance(to_epoch, int) or index < 0 or index >= len(chain):
            raise EpochTransitionError("unknown target epoch for commit anchor")
        transition = chain[index]["transition"]
        from .commit_sync import verify_commit_certificate_for_members
        if members.epoch != transition["from_epoch"]:
            raise EpochTransitionError("commit anchor validator set does not match transition source epoch")
        try:
            verify_commit_certificate_for_members(certificate, members)
        except Exception as exc:
            raise EpochTransitionError("invalid BFT commit anchor: " + str(exc)) from exc
        if (certificate.get("epoch") != transition["from_epoch"]
                or certificate.get("height") != transition["activation_height"] - 1
                or certificate.get("value") != {
                    "operation": "validator.epoch_transition",
                    "transition_hash": transition_hash(transition)}):
            raise EpochTransitionError("commit certificate does not anchor this epoch transition")
        encoded = rfc8785.dumps(dict(certificate)).decode("utf-8")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT certificate_json FROM epoch_commit_anchors WHERE to_epoch=?",
                             (to_epoch,)).fetchone()
            if row:
                if json.loads(row["certificate_json"]) != dict(certificate):
                    raise EpochTransitionError("conflicting commit anchor for epoch")
                db.commit()
                return False
            db.execute("INSERT INTO epoch_commit_anchors VALUES(?,?,?,?)",
                       (to_epoch, certificate["epoch"], certificate["height"], encoded))
            db.commit()
        return True

    def record_governance_authorization(self, to_epoch: int, bundle: Mapping[str, Any]) -> bool:
        chain = self._load_chain()
        index = to_epoch - self.genesis_set.epoch - 1
        if isinstance(to_epoch, bool) or not isinstance(to_epoch, int) or index < 0 or index >= len(chain):
            raise EpochTransitionError("unknown target epoch for governance authorization")
        encoded = rfc8785.dumps(dict(bundle)).decode("utf-8")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT bundle_json FROM epoch_governance_authorizations WHERE to_epoch=?",
                             (to_epoch,)).fetchone()
            if row:
                if json.loads(row["bundle_json"]) != dict(bundle):
                    raise EpochTransitionError("conflicting governance authorization for epoch")
                db.commit()
                return False
            db.execute("INSERT INTO epoch_governance_authorizations VALUES(?,?)", (to_epoch, encoded))
            db.commit()
        return True

    def get_governance_authorization(self, to_epoch: int) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute("SELECT bundle_json FROM epoch_governance_authorizations WHERE to_epoch=?",
                             (to_epoch,)).fetchone()
        return None if row is None else json.loads(row["bundle_json"])

    def get_commit_anchor(self, to_epoch: int) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute("SELECT certificate_json FROM epoch_commit_anchors WHERE to_epoch=?",
                             (to_epoch,)).fetchone()
        return None if row is None else json.loads(row["certificate_json"])

    def export_anchored_chain(self) -> list[dict[str, Any]]:
        result = []
        for certificate in self._load_chain():
            epoch = certificate["transition"]["to_epoch"]
            result.append({"transition_certificate": certificate,
                           "commit_certificate": self.get_commit_anchor(epoch),
                           "governance_bundle": self.get_governance_authorization(epoch)})
        return result

    def export_chain(self) -> list[dict[str, Any]]:
        return self._load_chain()
