"""OCW 0.1 canonical event signing and verification.

This module implements the proposed baseline in
protocol/signatures/OCW-0.1-CANONICAL-EVENT-SIGNATURES.md.
It is a cryptographic library component, not a complete identity,
authorization, consensus, or network implementation.
"""
from __future__ import annotations

import base64
import json
import math
import re
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from jsonschema import Draft202012Validator, FormatChecker

SIGNATURE_PREFIX = b"OCW-EVENT-V1\n"
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]{86}$")
_MAX_SAFE_INTEGER = (1 << 53) - 1


class OCWCryptoError(ValueError):
    """Base exception for malformed OCW cryptographic input."""


class DuplicateJSONMemberError(OCWCryptoError):
    """Raised when a JSON object contains a duplicate member name."""


def _reject_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJSONMemberError(f"duplicate JSON member: {key!r}")
        result[key] = value
    return result


def _reject_non_json_constant(value: str) -> None:
    raise OCWCryptoError(f"non-JSON numeric constant is not allowed: {value}")


def strict_json_loads(data: str | bytes) -> Any:
    """Parse JSON while rejecting duplicate names and NaN/Infinity tokens."""
    try:
        return json.loads(
            data,
            object_pairs_hook=_reject_duplicate_members,
            parse_constant=_reject_non_json_constant,
        )
    except OCWCryptoError:
        raise
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise OCWCryptoError(f"invalid JSON: {exc}") from exc


def _check_safe_integers(value: Any, path: str = "$") -> None:
    """Enforce the interoperable IEEE-754 safe-integer range from the spec."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, int):
        if not -_MAX_SAFE_INTEGER <= value <= _MAX_SAFE_INTEGER:
            raise OCWCryptoError(f"integer outside safe range at {path}")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise OCWCryptoError(f"non-finite number is not allowed at {path}")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check_safe_integers(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise OCWCryptoError(f"object member name is not a string at {path}")
            _check_safe_integers(item, f"{path}.{key}")
        return
    raise OCWCryptoError(f"unsupported JSON value at {path}: {type(value).__name__}")


def canonicalize_event(event: Mapping[str, Any]) -> bytes:
    """Return RFC 8785 JCS bytes for an event, excluding top-level signature."""
    if not isinstance(event, Mapping):
        raise OCWCryptoError("event must be a mapping")
    unsigned = dict(event)
    unsigned.pop("signature", None)
    _check_safe_integers(unsigned)
    try:
        return rfc8785.dumps(unsigned)
    except (TypeError, ValueError) as exc:
        raise OCWCryptoError(f"event cannot be canonicalized as RFC 8785 JSON: {exc}") from exc


def signature_message(event: Mapping[str, Any]) -> bytes:
    return SIGNATURE_PREFIX + canonicalize_event(event)


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate an Ed25519 keypair. Persist private keys securely outside this package."""
    private_key = Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def private_key_from_seed(seed: bytes) -> Ed25519PrivateKey:
    """Load a 32-byte Ed25519 private seed (never use public test seeds in production)."""
    if len(seed) != 32:
        raise OCWCryptoError("Ed25519 private seed must be exactly 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_from_raw(raw: bytes) -> Ed25519PublicKey:
    if len(raw) != 32:
        raise OCWCryptoError("Ed25519 public key must be exactly 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def raw_public_key_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode_signature(value: str) -> bytes:
    if not isinstance(value, str) or not _B64URL_RE.fullmatch(value):
        raise OCWCryptoError("signature must be 86-character unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "==")
    except (ValueError, base64.binascii.Error) as exc:
        raise OCWCryptoError("malformed base64url signature") from exc
    if len(raw) != 64 or _b64url_encode(raw) != value:
        raise OCWCryptoError("non-canonical base64url signature")
    return raw


def sign_event(
    event: Mapping[str, Any], private_key: Ed25519PrivateKey
) -> dict[str, Any]:
    """Return a new event containing its Ed25519 signature object."""
    if "signature" in event:
        raise OCWCryptoError("sign_event expects an unsigned event")
    signed = dict(event)
    signature = private_key.sign(signature_message(signed))
    signed["signature"] = {
        "algorithm": "Ed25519",
        "encoding": "base64url-nopad",
        "value": _b64url_encode(signature),
    }
    return signed


def verify_event(
    event: Mapping[str, Any], public_key: Ed25519PublicKey
) -> bool:
    """Verify an event signature. Returns False for a cryptographically invalid signature."""
    signature_object = event.get("signature")
    if not isinstance(signature_object, Mapping):
        raise OCWCryptoError("event is missing its signature object")
    if (
        signature_object.get("algorithm") != "Ed25519"
        or signature_object.get("encoding") != "base64url-nopad"
    ):
        raise OCWCryptoError("unsupported signature algorithm or encoding")
    signature = _b64url_decode_signature(signature_object.get("value"))
    try:
        public_key.verify(signature, signature_message(event))
        return True
    except InvalidSignature:
        return False


def validate_event(
    event: Mapping[str, Any], schema_path: str | Path | None = None
) -> None:
    """Validate an event against the repository's Draft 2020-12 event schema."""
    if schema_path is None:
        repo_root = Path(__file__).resolve().parents[3]
        schema_path = repo_root / "protocol" / "schemas" / "event.schema.json"
    schema = strict_json_loads(Path(schema_path).read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(dict(event)), key=lambda error: list(error.path))
    if errors:
        details = "; ".join(
            f"{'/'.join(map(str, error.absolute_path)) or '$'}: {error.message}"
            for error in errors
        )
        raise OCWCryptoError(f"event schema validation failed: {details}")
