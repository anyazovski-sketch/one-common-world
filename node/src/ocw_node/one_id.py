"""ONE ID Core: portable identity documents, key rotation and threshold recovery.

This module verifies cryptographic control transitions. It does not establish
real-world uniqueness, agent consciousness/autonomy, consensus, or network-wide
revocation; those are separate protocol layers.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DOC_DOMAIN = b"OCW-ONE-ID-DOC-V1\n"
RECOVERY_DOMAIN = b"OCW-ONE-ID-RECOVERY-V1\n"
TRANSITION_DOMAIN = b"OCW-ONE-ID-TRANSITION-V1\n"


class OneIDError(ValueError):
    """Invalid ONE ID document or control transition."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str, expected_length: int) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise OneIDError("expected unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except Exception as exc:
        raise OneIDError("invalid base64url value") from exc
    if len(raw) != expected_length or _b64e(raw) != value:
        raise OneIDError("invalid or non-canonical base64url length/value")
    return raw


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _public_key_text(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return _b64e(raw)


def _public_key_from_text(value: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(_b64d(value, 32))


def _doc_message(document: Mapping[str, Any]) -> bytes:
    unsigned = dict(document)
    unsigned.pop("signature", None)
    return DOC_DOMAIN + rfc8785.dumps(unsigned)


def _document_hash(document: Mapping[str, Any]) -> str:
    return _b64e(hashlib.sha256(rfc8785.dumps(dict(document))).digest())


def _sign_document(document: dict[str, Any], private_key: Ed25519PrivateKey) -> dict[str, Any]:
    result = dict(document)
    result["signature"] = {
        "algorithm": "Ed25519",
        "encoding": "base64url-nopad",
        "value": _b64e(private_key.sign(_doc_message(result))),
    }
    return result


def _verify_document_signature(document: Mapping[str, Any]) -> bool:
    sig = document.get("signature")
    controller = document.get("controller")
    if not isinstance(sig, Mapping) or not isinstance(controller, Mapping):
        raise OneIDError("document is missing signature or controller")
    if sig.get("algorithm") != "Ed25519" or sig.get("encoding") != "base64url-nopad":
        raise OneIDError("unsupported document signature format")
    signature = _b64d(sig.get("value", ""), 64)
    key = _public_key_from_text(controller.get("public_key", ""))
    try:
        key.verify(signature, _doc_message(document))
        return True
    except InvalidSignature:
        return False


def _validate_recovery_policy(policy: Mapping[str, Any]) -> None:
    guardians = policy.get("guardians")
    threshold = policy.get("threshold")
    if not isinstance(guardians, list) or not guardians:
        raise OneIDError("at least one recovery guardian is required")
    if not isinstance(threshold, int) or isinstance(threshold, bool):
        raise OneIDError("recovery threshold must be an integer")
    if not 1 <= threshold <= len(guardians):
        raise OneIDError("recovery threshold is outside guardian count")
    ids = [g.get("guardian_id") for g in guardians if isinstance(g, Mapping)]
    keys = [g.get("public_key") for g in guardians if isinstance(g, Mapping)]
    if len(ids) != len(guardians):
        raise OneIDError("guardian records must be objects")
    if any(not isinstance(item, str) or not item for item in ids):
        raise OneIDError("guardian_id values must be non-empty strings")
    if any(not isinstance(item, str) for item in keys):
        raise OneIDError("guardian public keys must be strings")
    if len(set(ids)) != len(ids):
        raise OneIDError("guardian records must have unique guardian_id values")
    if len(set(keys)) != len(keys):
        raise OneIDError("recovery guardian public keys must be unique")
    for key in keys:
        _public_key_from_text(key)


def create_one_id(
    participant_type: str,
    controller_private_key: Ed25519PrivateKey,
    recovery_guardians: Sequence[tuple[str, Ed25519PublicKey]],
    recovery_threshold: int,
    display_name: str | None = None,
) -> dict[str, Any]:
    """Create a new self-certifying ONE ID document with a predeclared recovery quorum."""
    if participant_type not in {"human", "ai_agent"}:
        raise OneIDError("participant_type must be 'human' or 'ai_agent'")
    if not recovery_guardians:
        raise OneIDError("recovery guardians must be configured at identity creation")
    guardians = [
        {"guardian_id": guardian_id, "public_key": _public_key_text(public_key)}
        for guardian_id, public_key in recovery_guardians
    ]
    policy = {"threshold": recovery_threshold, "guardians": guardians}
    _validate_recovery_policy(policy)
    raw_id = base64.b32encode(secrets.token_bytes(32)).decode("ascii").rstrip("=").lower()
    now = _now()
    document: dict[str, Any] = {
        "protocol": "ocw",
        "protocol_version": "0.1.0",
        "one_id": "one:" + raw_id,
        "revision": 1,
        "participant_type": participant_type,
        "created_at": now,
        "updated_at": now,
        "controller": {
            "key_id": "controller-1",
            "algorithm": "Ed25519",
            "encoding": "base64url-nopad",
            "public_key": _public_key_text(controller_private_key.public_key()),
        },
        "recovery": policy,
    }
    if display_name is not None:
        if not display_name.strip() or len(display_name) > 128:
            raise OneIDError("display_name must contain 1..128 characters")
        document["display_name"] = display_name
    return _sign_document(document, controller_private_key)


def verify_one_id(document: Mapping[str, Any], expected_one_id: str | None = None) -> bool:
    """Verify document self-signature and structural invariants."""
    if document.get("protocol") != "ocw" or document.get("protocol_version") != "0.1.0":
        raise OneIDError("unsupported ONE ID protocol/version")
    one_id = document.get("one_id")
    if not isinstance(one_id, str) or not one_id.startswith("one:"):
        raise OneIDError("invalid ONE ID identifier")
    if expected_one_id is not None and one_id != expected_one_id:
        raise OneIDError("ONE ID does not match expected identifier")
    if document.get("participant_type") not in {"human", "ai_agent"}:
        raise OneIDError("invalid participant type")
    if not isinstance(document.get("revision"), int) or isinstance(document.get("revision"), bool) or document["revision"] < 1:
        raise OneIDError("invalid document revision")
    if document["revision"] == 1 and "transition" in document:
        raise OneIDError("genesis ONE ID document must not contain a transition")
    if document["revision"] > 1 and not isinstance(document.get("transition"), Mapping):
        raise OneIDError("non-genesis ONE ID document requires a transition proof")
    controller = document.get("controller")
    if not isinstance(controller, Mapping) or controller.get("algorithm") != "Ed25519":
        raise OneIDError("invalid controller key")
    _public_key_from_text(controller.get("public_key", ""))
    recovery = document.get("recovery")
    if not isinstance(recovery, Mapping):
        raise OneIDError("missing recovery policy")
    _validate_recovery_policy(recovery)
    return _verify_document_signature(document)


def rotate_controller_key(
    current_document: Mapping[str, Any],
    current_private_key: Ed25519PrivateKey,
    new_private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    """Rotate controller key with explicit authorization from the current key."""
    if not verify_one_id(current_document):
        raise OneIDError("current ONE ID document signature is invalid")
    if _public_key_text(current_private_key.public_key()) != current_document["controller"]["public_key"]:
        raise OneIDError("current private key does not control this ONE ID")
    updated = {k: v for k, v in current_document.items() if k != "signature"}
    updated["revision"] += 1
    updated["updated_at"] = _now()
    new_public = _public_key_text(new_private_key.public_key())
    transition_payload = {
        "one_id": current_document["one_id"],
        "previous_revision": current_document["revision"],
        "new_revision": current_document["revision"] + 1,
        "previous_document_hash": _document_hash(current_document),
        "new_controller_public_key": new_public,
    }
    updated["transition"] = {
        "type": "controller_key_rotation",
        "previous_document_hash": transition_payload["previous_document_hash"],
        "authorization_signature": _b64e(
            current_private_key.sign(TRANSITION_DOMAIN + rfc8785.dumps(transition_payload))
        ),
    }
    updated["controller"] = {
        "key_id": f"controller-{updated['revision']}",
        "algorithm": "Ed25519",
        "encoding": "base64url-nopad",
        "public_key": new_public,
    }
    return _sign_document(updated, new_private_key)


def _recovery_statement(previous_document, new_public_key: str, nonce: str, issued_at: str) -> dict[str, Any]:
    return {
        "one_id": previous_document["one_id"],
        "previous_revision": previous_document["revision"],
        "new_revision": previous_document["revision"] + 1,
        "previous_document_hash": _document_hash(previous_document),
        "new_controller_public_key": new_public_key,
        "nonce": nonce,
        "issued_at": issued_at,
    }


def create_recovery_approvals(
    previous_document: Mapping[str, Any],
    new_controller_public_key: Ed25519PublicKey,
    guardian_private_keys: Mapping[str, Ed25519PrivateKey],
    nonce: str,
    issued_at: str | None = None,
) -> list[dict[str, str]]:
    """Create quorum signatures over a recovery statement."""
    if not verify_one_id(previous_document):
        raise OneIDError("previous document is invalid")
    if not nonce or len(nonce) > 128:
        raise OneIDError("a fresh non-empty recovery nonce is required")
    allowed = {g["guardian_id"]: g["public_key"] for g in previous_document["recovery"]["guardians"]}
    timestamp = issued_at or _now()
    statement = _recovery_statement(previous_document, _public_key_text(new_controller_public_key), nonce, timestamp)
    message = RECOVERY_DOMAIN + rfc8785.dumps(statement)
    approvals = []
    for guardian_id, private_key in guardian_private_keys.items():
        if guardian_id not in allowed:
            raise OneIDError(f"unknown recovery guardian: {guardian_id}")
        if _public_key_text(private_key.public_key()) != allowed[guardian_id]:
            raise OneIDError(f"private key does not match guardian {guardian_id}")
        approvals.append({"guardian_id": guardian_id, "signature": _b64e(private_key.sign(message))})
    if len(approvals) < previous_document["recovery"]["threshold"]:
        raise OneIDError("insufficient recovery approvals")
    return approvals


def recover_one_id(
    previous_document: Mapping[str, Any],
    new_controller_private_key: Ed25519PrivateKey,
    approvals: Sequence[Mapping[str, str]],
    nonce: str,
    issued_at: str,
) -> dict[str, Any]:
    """Recover control using the prior document's threshold guardian policy."""
    if not verify_one_id(previous_document):
        raise OneIDError("previous document is invalid")
    if not nonce or len(nonce) > 128:
        raise OneIDError("a fresh non-empty recovery nonce is required")
    statement = _recovery_statement(previous_document, _public_key_text(new_controller_private_key.public_key()), nonce, issued_at)
    message = RECOVERY_DOMAIN + rfc8785.dumps(statement)
    allowed = {g["guardian_id"]: g["public_key"] for g in previous_document["recovery"]["guardians"]}
    seen: set[str] = set()
    for approval in approvals:
        guardian_id = approval.get("guardian_id")
        if guardian_id not in allowed or guardian_id in seen:
            raise OneIDError("unknown or duplicate recovery guardian approval")
        seen.add(guardian_id)
        signature = _b64d(approval.get("signature", ""), 64)
        try:
            _public_key_from_text(allowed[guardian_id]).verify(signature, message)
        except InvalidSignature as exc:
            raise OneIDError(f"invalid approval from guardian {guardian_id}") from exc
    if len(seen) < previous_document["recovery"]["threshold"]:
        raise OneIDError("recovery threshold not met")
    updated = {k: v for k, v in previous_document.items() if k != "signature"}
    updated["revision"] += 1
    updated["updated_at"] = issued_at
    updated["controller"] = {
        "key_id": f"controller-{updated['revision']}",
        "algorithm": "Ed25519",
        "encoding": "base64url-nopad",
        "public_key": _public_key_text(new_controller_private_key.public_key()),
    }
    updated["transition"] = {
        "type": "threshold_recovery",
        "previous_document_hash": _document_hash(previous_document),
        "nonce": nonce,
        "issued_at": issued_at,
        "approvals": [dict(item) for item in approvals],
    }
    recovered = _sign_document(updated, new_controller_private_key)
    if not verify_one_id(recovered, expected_one_id=previous_document["one_id"]):
        raise OneIDError("recovered identity document failed self-verification")
    return recovered



def verify_one_id_transition(
    previous_document: Mapping[str, Any],
    current_document: Mapping[str, Any],
) -> bool:
    """Verify an adjacent revision and its old-key or guardian authorization."""
    if not verify_one_id(previous_document) or not verify_one_id(current_document):
        return False
    if current_document.get("one_id") != previous_document.get("one_id"):
        raise OneIDError("transition changes ONE ID")
    if current_document.get("revision") != previous_document.get("revision") + 1:
        raise OneIDError("transition revision is not the next revision")
    for field in ("participant_type", "created_at", "recovery"):
        if current_document.get(field) != previous_document.get(field):
            raise OneIDError(f"transition unexpectedly changes {field}")
    transition = current_document.get("transition")
    if not isinstance(transition, Mapping):
        raise OneIDError("next revision is missing its transition proof")
    expected_hash = _document_hash(previous_document)
    if transition.get("previous_document_hash") != expected_hash:
        raise OneIDError("transition does not reference the supplied previous document")
    new_public = current_document["controller"]["public_key"]
    if transition.get("type") == "controller_key_rotation":
        payload = {
            "one_id": previous_document["one_id"],
            "previous_revision": previous_document["revision"],
            "new_revision": current_document["revision"],
            "previous_document_hash": expected_hash,
            "new_controller_public_key": new_public,
        }
        signature = _b64d(transition.get("authorization_signature", ""), 64)
        old_key = _public_key_from_text(previous_document["controller"]["public_key"])
        try:
            old_key.verify(signature, TRANSITION_DOMAIN + rfc8785.dumps(payload))
        except InvalidSignature:
            return False
        return True
    if transition.get("type") == "threshold_recovery":
        nonce = transition.get("nonce")
        issued_at = transition.get("issued_at")
        if not isinstance(nonce, str) or not nonce or not isinstance(issued_at, str):
            raise OneIDError("recovery transition is missing nonce or timestamp")
        statement = _recovery_statement(previous_document, new_public, nonce, issued_at)
        message = RECOVERY_DOMAIN + rfc8785.dumps(statement)
        guardians = {g["guardian_id"]: g["public_key"] for g in previous_document["recovery"]["guardians"]}
        approvals = transition.get("approvals")
        if not isinstance(approvals, list):
            raise OneIDError("recovery transition approvals must be an array")
        seen: set[str] = set()
        for approval in approvals:
            guardian_id = approval.get("guardian_id")
            if guardian_id not in guardians or guardian_id in seen:
                raise OneIDError("unknown or duplicate recovery guardian approval")
            seen.add(guardian_id)
            signature = _b64d(approval.get("signature", ""), 64)
            try:
                _public_key_from_text(guardians[guardian_id]).verify(signature, message)
            except InvalidSignature:
                return False
        return len(seen) >= previous_document["recovery"]["threshold"]
    raise OneIDError("unsupported ONE ID transition type")


def encrypt_private_key(private_key: Ed25519PrivateKey, password: bytes) -> bytes:
    """Serialize a private key as password-encrypted PKCS#8 PEM bytes."""
    if not password:
        raise OneIDError("a non-empty encryption password is required")
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    )


def decrypt_private_key(encrypted_pem: bytes, password: bytes) -> Ed25519PrivateKey:
    """Load a password-encrypted PKCS#8 Ed25519 private key."""
    try:
        key = serialization.load_pem_private_key(encrypted_pem, password=password)
    except (TypeError, ValueError) as exc:
        raise OneIDError("cannot decrypt private key with supplied password") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise OneIDError("stored key is not Ed25519")
    return key
