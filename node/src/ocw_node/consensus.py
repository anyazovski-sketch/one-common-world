"""BFT consensus primitives for the OCW ONE ID registry.

This module implements validator-set checks, signed phase votes, quorum-certificate
verification, and durable per-round anti-equivocation. It is NOT yet a complete
networked PBFT/view-change state machine or a globally consistent registry.
"""
from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto import raw_public_key_bytes

VOTE_DOMAIN = b"OCW-CONSENSUS-VOTE-V1\\n"
PHASES = {"PREPARE", "COMMIT"}


class ConsensusError(ValueError):
    """Invalid membership, vote, quorum certificate, or local vote lock."""


def _safe_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ConsensusError(f"{field} must be a non-negative integer")
    return value


def _hash_text(value: Any) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ConsensusError("value_hash must be a 32-byte lowercase hex digest")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ConsensusError("value_hash must be hexadecimal") from exc
    if len(raw) != 32 or value != value.lower():
        raise ConsensusError("value_hash must be a 32-byte lowercase hex digest")
    return value


class ValidatorSet:
    """Immutable validator membership for one epoch.

    Membership changes are external governance decisions and take effect only
    at an explicitly agreed next epoch.
    """
    def __init__(self, epoch: int, validators: Mapping[str, Ed25519PublicKey], fault_tolerance: int):
        self.epoch = _safe_int(epoch, "epoch")
        self.fault_tolerance = _safe_int(fault_tolerance, "fault_tolerance")
        if not isinstance(validators, Mapping) or not validators:
            raise ConsensusError("validator set must not be empty")
        if any(not isinstance(k, str) or not k for k in validators):
            raise ConsensusError("validator IDs must be non-empty strings")
        if any(not isinstance(v, Ed25519PublicKey) for v in validators.values()):
            raise ConsensusError("every validator must have an Ed25519 public key")
        if len(validators) < 3 * self.fault_tolerance + 1:
            raise ConsensusError("validator set must satisfy N >= 3f + 1")
        key_bytes = [raw_public_key_bytes(key) for key in validators.values()]
        if len(set(key_bytes)) != len(key_bytes):
            raise ConsensusError("validator public keys must be unique")
        self.validators = dict(validators)
        self.quorum_size = 2 * self.fault_tolerance + 1

    def contains(self, validator_id: str) -> bool:
        return validator_id in self.validators


def _vote_statement(vote: Mapping[str, Any]) -> dict[str, Any]:
    required = {"protocol", "protocol_version", "epoch", "height", "round",
                "phase", "value_hash", "validator_id"}
    if not isinstance(vote, Mapping) or set(vote) != required | {"signature"}:
        raise ConsensusError("malformed consensus vote")
    if vote["protocol"] != "ocw-consensus" or vote["protocol_version"] != "0.1.0":
        raise ConsensusError("unsupported consensus vote protocol")
    _safe_int(vote["epoch"], "epoch")
    _safe_int(vote["height"], "height")
    _safe_int(vote["round"], "round")
    if vote["phase"] not in PHASES:
        raise ConsensusError("unsupported consensus phase")
    _hash_text(vote["value_hash"])
    if not isinstance(vote["validator_id"], str) or not vote["validator_id"]:
        raise ConsensusError("invalid validator_id")
    return {key: vote[key] for key in sorted(required)}


def create_vote(private_key: Ed25519PrivateKey, validator_id: str, epoch: int,
                height: int, round_number: int, phase: str, value_hash: str) -> dict[str, Any]:
    unsigned = {
        "protocol": "ocw-consensus",
        "protocol_version": "0.1.0",
        "epoch": _safe_int(epoch, "epoch"),
        "height": _safe_int(height, "height"),
        "round": _safe_int(round_number, "round"),
        "phase": phase,
        "value_hash": _hash_text(value_hash),
        "validator_id": validator_id,
    }
    _vote_statement({**unsigned, "signature": ""})
    signature = private_key.sign(VOTE_DOMAIN + rfc8785.dumps(unsigned))
    import base64
    encoded = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return {**unsigned, "signature": encoded}


def verify_vote(vote: Mapping[str, Any], validator_set: ValidatorSet) -> bool:
    unsigned = _vote_statement(vote)
    if vote["epoch"] != validator_set.epoch:
        raise ConsensusError("vote belongs to a different validator epoch")
    public_key = validator_set.validators.get(vote["validator_id"])
    if public_key is None:
        raise ConsensusError("vote signer is not in the validator set")
    import base64
    signature_text = vote["signature"]
    if not isinstance(signature_text, str):
        raise ConsensusError("invalid vote signature encoding")
    try:
        signature = base64.urlsafe_b64decode(signature_text + "=" * ((4 - len(signature_text) % 4) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise ConsensusError("invalid vote signature encoding") from exc
    if len(signature) != 64 or base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii") != signature_text:
        raise ConsensusError("invalid vote signature encoding")
    try:
        public_key.verify(signature, VOTE_DOMAIN + rfc8785.dumps(unsigned))
    except InvalidSignature as exc:
        raise ConsensusError("invalid consensus vote signature") from exc
    return True


def verify_quorum_certificate(votes: list[Mapping[str, Any]], validator_set: ValidatorSet) -> dict[str, Any]:
    if not isinstance(votes, list):
        raise ConsensusError("quorum certificate must be a list of votes")
    if len(votes) < validator_set.quorum_size:
        raise ConsensusError("quorum certificate is below the required threshold")
    signers: set[str] = set()
    reference = None
    for vote in votes:
        verify_vote(vote, validator_set)
        statement = _vote_statement(vote)
        slot = tuple(statement[k] for k in ("epoch", "height", "round", "phase", "value_hash"))
        if reference is None:
            reference = slot
        elif slot != reference:
            raise ConsensusError("quorum certificate contains conflicting vote statements")
        signer = statement["validator_id"]
        if signer in signers:
            raise ConsensusError("quorum certificate contains duplicate validator votes")
        signers.add(signer)
    if len(signers) < validator_set.quorum_size:
        raise ConsensusError("quorum certificate has insufficient distinct validators")
    return {
        "epoch": reference[0],
        "height": reference[1],
        "round": reference[2],
        "phase": reference[3],
        "value_hash": reference[4],
        "signers": sorted(signers),
        "quorum": len(signers),
    }


class PersistentVoteStore:
    """Durable local anti-equivocation lock for each (epoch,height,round,phase)."""

    def __init__(self, database: str | Path):
        self.database = str(database)
        with sqlite3.connect(self.database) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS consensus_votes (
                    epoch INTEGER NOT NULL,
                    height INTEGER NOT NULL,
                    round INTEGER NOT NULL,
                    phase TEXT NOT NULL,
                    value_hash TEXT NOT NULL,
                    vote_json BLOB NOT NULL,
                    PRIMARY KEY(epoch, height, round, phase)
                )
            """)

    def cast_vote(self, private_key: Ed25519PrivateKey, validator_id: str,
                  validator_set: ValidatorSet, height: int, round_number: int,
                  phase: str, value_hash: str) -> dict[str, Any]:
        if not validator_set.contains(validator_id):
            raise ConsensusError("local validator is not in the active validator set")
        if raw_public_key_bytes(private_key.public_key()) != raw_public_key_bytes(validator_set.validators[validator_id]):
            raise ConsensusError("local private key does not match validator membership")
        vote = create_vote(private_key, validator_id, validator_set.epoch,
                           height, round_number, phase, value_hash)
        import json
        encoded = rfc8785.dumps(vote)
        with sqlite3.connect(self.database, timeout=30, isolation_level=None) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT value_hash, vote_json FROM consensus_votes WHERE epoch=? AND height=? AND round=? AND phase=?",
                (validator_set.epoch, height, round_number, phase),
            ).fetchone()
            if row:
                if row[0] != value_hash:
                    raise ConsensusError("persistent vote lock prevents equivocation")
                db.commit()
                return json.loads(row[1])
            db.execute(
                "INSERT INTO consensus_votes(epoch,height,round,phase,value_hash,vote_json) VALUES(?,?,?,?,?,?)",
                (validator_set.epoch, height, round_number, phase, value_hash, encoded.decode("utf-8")),
            )
            db.commit()
        return vote
