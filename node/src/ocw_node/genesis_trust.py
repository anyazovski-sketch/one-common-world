"""Operator-pinned, signed Genesis trust configuration for OCW nodes.

The trust-authority public key must be provisioned out of band. A manifest
signature is not a substitute for that independent pin.
"""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .crypto import strict_json_loads

GENESIS_TRUST_PROTOCOL = "ocw-genesis-trust"
GENESIS_TRUST_VERSION = "1"
GENESIS_TRUST_PREFIX = b"OCW-GENESIS-TRUST-V1\\n"
_REQUIRED_GENESIS_FIELDS = {
    "network_id", "genesis_epoch", "validator_fault_tolerance", "validator_set_hash",
    "ruleset_hash", "original_creator_one_id",
}


class GenesisTrustError(ValueError):
    """Genesis trust configuration is malformed or untrusted."""


def _decode_b64url(value: Any, expected_size: int, label: str) -> bytes:
    if not isinstance(value, str) or not value.isascii():
        raise GenesisTrustError(label + " must be canonical unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise GenesisTrustError(label + " is malformed") from exc
    if (len(raw) != expected_size
            or base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value):
        raise GenesisTrustError(label + " has invalid length or non-canonical encoding")
    return raw


def _sha256_hex(value: Any, label: str) -> None:
    if (not isinstance(value, str) or len(value) != 64
            or any(ch not in "0123456789abcdef" for ch in value)):
        raise GenesisTrustError(label + " must be lowercase SHA-256 hex")


def canonical_genesis_bytes(genesis: Mapping[str, Any]) -> bytes:
    if not isinstance(genesis, Mapping) or set(genesis) != _REQUIRED_GENESIS_FIELDS:
        raise GenesisTrustError("genesis object has missing or unknown fields")
    if (not isinstance(genesis["network_id"], str) or not genesis["network_id"]
            or not genesis["network_id"].isascii()):
        raise GenesisTrustError("genesis network_id must be non-empty ASCII")
    if type(genesis["genesis_epoch"]) is not int or genesis["genesis_epoch"] != 0:
        raise GenesisTrustError("genesis_epoch must be exactly zero")
    fault_tolerance = genesis["validator_fault_tolerance"]
    if type(fault_tolerance) is not int or fault_tolerance < 0:
        raise GenesisTrustError("validator_fault_tolerance must be a non-negative integer")
    for field in ("validator_set_hash", "ruleset_hash"):
        _sha256_hex(genesis[field], field)
    creator = genesis["original_creator_one_id"]
    if not isinstance(creator, str) or not creator or not creator.isascii():
        raise GenesisTrustError("original_creator_one_id must be a non-empty ASCII ONE ID")
    try:
        return rfc8785.dumps(dict(genesis))
    except (TypeError, ValueError) as exc:
        raise GenesisTrustError("genesis cannot be canonicalized") from exc


@dataclass(frozen=True)
class VerifiedGenesisTrust:
    network_id: str
    genesis_hash: str
    genesis_epoch: int
    validator_set_hash: str
    ruleset_hash: str
    original_creator_one_id: str
    trust_authority_key_id: str
    manifest_digest: str


def verify_genesis_trust(
    manifest: Mapping[str, Any], pinned_authority_public_key: str,
) -> VerifiedGenesisTrust:
    """Verify a signed manifest against an independently pinned Ed25519 key."""
    expected = {
        "protocol", "protocol_version", "genesis", "genesis_hash",
        "trust_authority_key_id", "signature",
    }
    if not isinstance(manifest, Mapping) or set(manifest) != expected:
        raise GenesisTrustError("Genesis manifest has missing or unknown fields")
    if (manifest["protocol"] != GENESIS_TRUST_PROTOCOL
            or manifest["protocol_version"] != GENESIS_TRUST_VERSION):
        raise GenesisTrustError("unsupported Genesis trust protocol/version")
    genesis = manifest["genesis"]
    canonical = canonical_genesis_bytes(genesis)
    actual_hash = hashlib.sha256(canonical).hexdigest()
    if manifest["genesis_hash"] != actual_hash:
        raise GenesisTrustError("Genesis content hash mismatch")
    key_id = manifest["trust_authority_key_id"]
    if not isinstance(key_id, str) or not key_id or not key_id.isascii():
        raise GenesisTrustError("trust_authority_key_id must be non-empty ASCII")
    signature = manifest["signature"]
    if not isinstance(signature, Mapping) or set(signature) != {"algorithm", "encoding", "value"}:
        raise GenesisTrustError("manifest signature object is malformed")
    if signature["algorithm"] != "Ed25519" or signature["encoding"] != "base64url-nopad":
        raise GenesisTrustError("unsupported Genesis manifest signature")
    public_raw = _decode_b64url(pinned_authority_public_key, 32, "pinned trust key")
    signature_raw = _decode_b64url(signature["value"], 64, "manifest signature")
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    try:
        message = GENESIS_TRUST_PREFIX + rfc8785.dumps(unsigned)
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature_raw, message)
    except InvalidSignature as exc:
        raise GenesisTrustError("Genesis manifest signature is not trusted") from exc
    except (TypeError, ValueError) as exc:
        raise GenesisTrustError("Genesis manifest is not canonical JSON") from exc
    return VerifiedGenesisTrust(
        network_id=genesis["network_id"],
        genesis_hash="sha256:" + actual_hash,
        genesis_epoch=genesis["genesis_epoch"],
        validator_set_hash=genesis["validator_set_hash"],
        ruleset_hash=genesis["ruleset_hash"],
        original_creator_one_id=genesis["original_creator_one_id"],
        trust_authority_key_id=key_id,
        manifest_digest=hashlib.sha256(rfc8785.dumps(dict(manifest))).hexdigest(),
    )


def load_genesis_trust(manifest_json: str | bytes, pinned_authority_public_key: str) -> VerifiedGenesisTrust:
    try:
        document = strict_json_loads(manifest_json)
    except (TypeError, ValueError) as exc:
        raise GenesisTrustError("cannot parse strict Genesis manifest JSON: " + str(exc)) from exc
    return verify_genesis_trust(document, pinned_authority_public_key)
