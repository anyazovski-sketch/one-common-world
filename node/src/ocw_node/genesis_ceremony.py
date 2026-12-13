"""Unanimous initial-validator Genesis ceremony.

This is an offline, deterministic ceremony artifact. It proves unanimous
pre-genesis consent; it is not itself a BFT commit or a live network deployment.
"""
from __future__ import annotations

import base64
import hashlib
from typing import Any, Mapping

import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .bft import value_digest
from .genesis_trust import canonical_genesis_bytes

CEREMONY_PROTOCOL = "ocw-genesis-ceremony"
CEREMONY_VERSION = "1"
CEREMONY_PREFIX = b"OCW-GENESIS-CEREMONY-V1\n"


class GenesisCeremonyError(ValueError):
    """Invalid or incomplete unanimous Genesis ceremony."""


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(value: Any, size: int, label: str) -> bytes:
    if not isinstance(value, str) or not value.isascii():
        raise GenesisCeremonyError(label + " must be unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise GenesisCeremonyError(label + " is malformed") from exc
    if len(raw) != size or _b64(raw) != value:
        raise GenesisCeremonyError(label + " has invalid length or encoding")
    return raw


def build_genesis_proposal(genesis: Mapping[str, Any],
                           initial_validators: Mapping[str, str]) -> dict[str, Any]:
    """Build the exact proposal every initial validator must independently sign."""
    canonical_genesis = canonical_genesis_bytes(genesis)
    if not isinstance(initial_validators, Mapping) or not initial_validators:
        raise GenesisCeremonyError("initial validator set cannot be empty")
    validators = {}
    for validator_id, public_key in initial_validators.items():
        if not isinstance(validator_id, str) or not validator_id or not validator_id.isascii():
            raise GenesisCeremonyError("validator IDs must be non-empty ASCII")
        _unb64(public_key, 32, "validator public key")
        validators[validator_id] = public_key
    if len(validators) != len(initial_validators):
        raise GenesisCeremonyError("duplicate initial validator IDs")
    ordered = dict(sorted(validators.items()))
    validator_statement = {
        "epoch": 0,
        "fault_tolerance": genesis["validator_fault_tolerance"],
        "validators": [
            {"validator_id": validator_id, "public_key": public_key}
            for validator_id, public_key in ordered.items()
        ],
    }
    if hashlib.sha256(rfc8785.dumps(validator_statement)).hexdigest() != genesis["validator_set_hash"]:
        raise GenesisCeremonyError("initial validator keys do not match Genesis validator_set_hash")
    body = {
        "protocol": CEREMONY_PROTOCOL,
        "protocol_version": CEREMONY_VERSION,
        "genesis": dict(genesis),
        "genesis_hash": hashlib.sha256(canonical_genesis).hexdigest(),
        "initial_validators": ordered,
    }
    digest = hashlib.sha256(CEREMONY_PREFIX + rfc8785.dumps(body)).hexdigest()
    return {**body, "proposal_digest": digest}


def sign_genesis_proposal(proposal: Mapping[str, Any], validator_id: str,
                          private_key: Ed25519PrivateKey) -> dict[str, str]:
    """Create one validator's approval; private keys never enter the artifact."""
    if proposal.get("protocol") != CEREMONY_PROTOCOL:
        raise GenesisCeremonyError("unsupported ceremony proposal")
    public_key = proposal.get("initial_validators", {}).get(validator_id)
    if public_key is None:
        raise GenesisCeremonyError("signer is not an initial validator")
    actual_public = _b64(private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    if actual_public != public_key:
        raise GenesisCeremonyError("private key does not match the selected validator")
    digest = proposal.get("proposal_digest")
    unsigned = {key: value for key, value in proposal.items() if key != "proposal_digest"}
    expected = hashlib.sha256(CEREMONY_PREFIX + rfc8785.dumps(unsigned)).hexdigest()
    if digest != expected:
        raise GenesisCeremonyError("proposal digest mismatch")
    signature = private_key.sign(CEREMONY_PREFIX + rfc8785.dumps(unsigned))
    return {"validator_id": validator_id, "signature": _b64(signature)}


def verify_genesis_ceremony_certificate(certificate: Mapping[str, Any],
                                        expected_digest: str | None = None) -> dict[str, Any]:
    required = {"protocol", "protocol_version", "genesis", "genesis_hash",
                "initial_validators", "proposal_digest", "approvals"}
    if not isinstance(certificate, Mapping) or set(certificate) != required:
        raise GenesisCeremonyError("ceremony certificate has missing or unknown fields")
    if certificate["protocol"] != CEREMONY_PROTOCOL or certificate["protocol_version"] != CEREMONY_VERSION:
        raise GenesisCeremonyError("unsupported Genesis ceremony version")
    proposal = build_genesis_proposal(certificate["genesis"], certificate["initial_validators"])
    if certificate["genesis_hash"] != proposal["genesis_hash"]:
        raise GenesisCeremonyError("Genesis hash mismatch")
    if certificate["proposal_digest"] != proposal["proposal_digest"]:
        raise GenesisCeremonyError("proposal digest mismatch")
    if expected_digest is not None and certificate["proposal_digest"] != expected_digest:
        raise GenesisCeremonyError("ceremony digest differs from operator-pinned digest")
    approvals = certificate["approvals"]
    if not isinstance(approvals, list):
        raise GenesisCeremonyError("approvals must be a list")
    by_id = {}
    for approval in approvals:
        if not isinstance(approval, Mapping) or set(approval) != {"validator_id", "signature"}:
            raise GenesisCeremonyError("malformed validator approval")
        validator_id = approval["validator_id"]
        if not isinstance(validator_id, str) or validator_id in by_id:
            raise GenesisCeremonyError("duplicate or invalid validator approval")
        by_id[validator_id] = approval["signature"]
    validator_ids = set(proposal["initial_validators"])
    if set(by_id) != validator_ids:
        missing = sorted(validator_ids - set(by_id))
        extra = sorted(set(by_id) - validator_ids)
        raise GenesisCeremonyError(f"unanimous approval required; missing={missing}, extra={extra}")
    unsigned = {key: value for key, value in proposal.items() if key != "proposal_digest"}
    message = CEREMONY_PREFIX + rfc8785.dumps(unsigned)
    for validator_id, public_key in proposal["initial_validators"].items():
        signature = _unb64(by_id[validator_id], 64, "validator signature")
        try:
            Ed25519PublicKey.from_public_bytes(_unb64(public_key, 32, "validator public key")).verify(signature, message)
        except InvalidSignature as exc:
            raise GenesisCeremonyError("invalid approval from " + validator_id) from exc
    return {
        "genesis_hash": "sha256:" + proposal["genesis_hash"],
        "proposal_digest": proposal["proposal_digest"],
        "network_id": proposal["genesis"]["network_id"],
        "validator_count": len(validator_ids),
        "approval_count": len(by_id),
        "unanimous": True,
    }


def finalize_genesis_ceremony(proposal: Mapping[str, Any],
                              approvals: list[Mapping[str, str]]) -> dict[str, Any]:
    certificate = {
        key: value for key, value in proposal.items() if key != "proposal_digest"
    }
    certificate["proposal_digest"] = proposal.get("proposal_digest")
    certificate["approvals"] = sorted(
        [dict(item) for item in approvals], key=lambda item: item.get("validator_id", "")
    )
    verify_genesis_ceremony_certificate(certificate)
    return certificate


def build_network_genesis_command(certificate: Mapping[str, Any]) -> dict[str, Any]:
    """Build the exact deterministic BFT command carrying the unanimous certificate."""
    verified = verify_genesis_ceremony_certificate(certificate)
    return {
        "operation": "network.genesis",
        "network_id": verified["network_id"],
        "genesis_hash": verified["genesis_hash"],
        "original_creator_one_id": certificate["genesis"]["original_creator_one_id"],
        "ceremony_certificate": dict(certificate),
    }


def network_genesis_command_digest(certificate: Mapping[str, Any]) -> str:
    """Return the digest expected by MainnetCreatorRewardVerifier."""
    return "sha256:" + value_digest(build_network_genesis_command(certificate))
