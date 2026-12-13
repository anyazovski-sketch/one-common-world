"""Dynamic, privacy-preserving AI-agent protocol verification for ONE ID.

This verifies cryptographic control and conformance to a machine-readable
challenge protocol. It does not detect consciousness or prove that no human
assisted with the agent.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .one_id import OneIDError, verify_one_id

PROTOCOL = "ocw-ai-agent-verification"
VERSION = "1"
CHALLENGE_DOMAIN = b"OCW-AI-AGENT-CHALLENGE-V1\n"
SESSION_DOMAIN = b"OCW-AI-AGENT-SESSION-BINDING-V1\n"
RESPONSE_DOMAIN = b"OCW-AI-AGENT-RESPONSE-V1\n"
CREDENTIAL_DOMAIN = b"OCW-AI-AGENT-CREDENTIAL-V1\n"


class AgentVerificationError(ValueError):
    """Invalid agent challenge, response, credential, or replay."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str, length: int) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise AgentVerificationError("invalid base64url value")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except Exception as exc:
        raise AgentVerificationError("invalid base64url value") from exc
    if len(raw) != length or _b64e(raw) != value:
        raise AgentVerificationError("invalid base64url length or encoding")
    return raw


def _public_text(key: Ed25519PublicKey) -> str:
    return _b64e(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def _public_key(value: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(_b64d(value, 32))


def _now(value: datetime | None = None) -> datetime:
    result = value or datetime.now(timezone.utc)
    if result.tzinfo is None:
        raise AgentVerificationError("timestamps must be timezone-aware")
    return result.astimezone(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_stamp(value: str) -> datetime:
    if not isinstance(value, str):
        raise AgentVerificationError("timestamp must be a string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AgentVerificationError("invalid timestamp") from exc
    if parsed.tzinfo is None:
        raise AgentVerificationError("timestamp must include timezone")
    return parsed.astimezone(timezone.utc)


def _signed_payload(document: Mapping[str, Any], signature_field: str) -> bytes:
    unsigned = dict(document)
    unsigned.pop(signature_field, None)
    return rfc8785.dumps(unsigned)


def create_session_binding(
    one_id_document: Mapping[str, Any],
    challenge_id: str,
    session_private_key: Ed25519PrivateKey,
    controller_private_key: Ed25519PrivateKey,
) -> dict[str, str]:
    """Bind a fresh ephemeral session key to an AI ONE ID using its controller key."""
    try:
        if not verify_one_id(one_id_document):
            raise AgentVerificationError("ONE ID document signature is invalid")
    except OneIDError as exc:
        raise AgentVerificationError(str(exc)) from exc
    if one_id_document.get("participant_type") != "ai_agent":
        raise AgentVerificationError("AI-agent verification requires participant_type=ai_agent")
    controller_key = one_id_document["controller"]["public_key"]
    if _public_text(controller_private_key.public_key()) != controller_key:
        raise AgentVerificationError("controller private key does not control this ONE ID")
    binding = {
        "protocol": PROTOCOL,
        "version": VERSION,
        "one_id": one_id_document["one_id"],
        "challenge_id": challenge_id,
        "session_public_key": _public_text(session_private_key.public_key()),
    }
    binding["controller_signature"] = _b64e(
        controller_private_key.sign(SESSION_DOMAIN + rfc8785.dumps(binding))
    )
    return binding


class ChallengeRegistry:
    """SQLite-backed single-use challenge registry shared by a verifier instance."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        with self._connect() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS agent_challenges ("
                "challenge_id TEXT PRIMARY KEY, one_id TEXT NOT NULL, "
                "expires_at TEXT NOT NULL, consumed INTEGER NOT NULL DEFAULT 0)"
            )

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def register(self, challenge_id: str, one_id: str, expires_at: str) -> None:
        try:
            with self._connect() as db:
                db.execute(
                    "INSERT INTO agent_challenges(challenge_id, one_id, expires_at, consumed) "
                    "VALUES (?, ?, ?, 0)", (challenge_id, one_id, expires_at)
                )
        except sqlite3.IntegrityError as exc:
            raise AgentVerificationError("challenge ID already exists") from exc

    def consume(self, challenge_id: str, one_id: str, now: datetime) -> None:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT one_id, expires_at, consumed FROM agent_challenges WHERE challenge_id=?",
                (challenge_id,),
            ).fetchone()
            if row is None or row[0] != one_id:
                db.rollback()
                raise AgentVerificationError("challenge is unknown or bound to another ONE ID")
            if row[2]:
                db.rollback()
                raise AgentVerificationError("challenge has already been used")
            if now >= _parse_stamp(row[1]):
                db.rollback()
                raise AgentVerificationError("challenge has expired")
            db.execute(
                "UPDATE agent_challenges SET consumed=1 WHERE challenge_id=?",
                (challenge_id,),
            )
            db.commit()


def issue_agent_challenge(
    one_id_document: Mapping[str, Any],
    session_binding: Mapping[str, Any],
    verifier_private_key: Ed25519PrivateKey,
    registry: ChallengeRegistry,
    *,
    now: datetime | None = None,
    ttl_seconds: int = 300,
) -> dict[str, Any]:
    """Issue a fresh signed challenge and register it for one-time consumption."""
    try:
        if not verify_one_id(one_id_document):
            raise AgentVerificationError("ONE ID document signature is invalid")
    except OneIDError as exc:
        raise AgentVerificationError(str(exc)) from exc
    if one_id_document.get("participant_type") != "ai_agent":
        raise AgentVerificationError("AI-agent verification requires participant_type=ai_agent")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 30 <= ttl_seconds <= 900:
        raise AgentVerificationError("challenge TTL must be between 30 and 900 seconds")
    binding = dict(session_binding)
    signature = binding.pop("controller_signature", None)
    if set(binding) != {"protocol", "version", "one_id", "challenge_id", "session_public_key"}:
        raise AgentVerificationError("session binding has missing or unknown fields")
    if binding["protocol"] != PROTOCOL or binding["version"] != VERSION:
        raise AgentVerificationError("unsupported session binding")
    if binding["one_id"] != one_id_document["one_id"]:
        raise AgentVerificationError("session binding belongs to another ONE ID")
    try:
        _public_key(binding["session_public_key"]).verify(
            _b64d(signature, 64), SESSION_DOMAIN + rfc8785.dumps(binding)
        ) if False else None
        controller = _public_key(one_id_document["controller"]["public_key"])
        controller.verify(_b64d(signature, 64), SESSION_DOMAIN + rfc8785.dumps(binding))
    except (InvalidSignature, TypeError, KeyError, ValueError) as exc:
        raise AgentVerificationError("invalid controller session-binding signature") from exc

    current = _now(now)
    challenge_id = binding["challenge_id"]
    if not isinstance(challenge_id, str) or len(challenge_id) < 16:
        raise AgentVerificationError("challenge_id is invalid")
    nonce = secrets.token_bytes(32)
    seed = secrets.token_bytes(32)
    transform_input = _b64e(seed)
    state_token = hashlib.sha256(nonce + seed).hexdigest()
    tool_key = _b64e(seed[:12])
    mock_value = hashlib.sha256(b"ocw-mock-tool-v1" + seed).hexdigest()
    body = {
        "protocol": PROTOCOL,
        "version": VERSION,
        "challenge_id": challenge_id,
        "one_id": one_id_document["one_id"],
        "session_public_key": binding["session_public_key"],
        "nonce": _b64e(nonce),
        "issued_at": _stamp(current),
        "expires_at": _stamp(current + timedelta(seconds=ttl_seconds)),
        "tasks": {
            "transform": {"input": transform_input, "operation": "sha256_utf8_hex"},
            "state": {
                "step_1": "return_state_token",
                "step_2": "hash_state_token_with_challenge_id",
            },
            "mock_tool": {"tool": "mock.lookup", "key": tool_key},
            "error_recovery": {"input_type": "malformed_object", "expected_error": "invalid_input"},
        },
    }
    challenge = dict(body)
    challenge["verifier_signature"] = _b64e(
        verifier_private_key.sign(CHALLENGE_DOMAIN + rfc8785.dumps(body))
    )
    registry.register(challenge_id, one_id_document["one_id"], body["expires_at"])
    return challenge


def _expected_task_results(challenge: Mapping[str, Any]) -> dict[str, Any]:
    tasks = challenge["tasks"]
    seed = _b64d(tasks["transform"]["input"], 32)
    nonce = _b64d(challenge["nonce"], 32)
    state_token = hashlib.sha256(nonce + seed).hexdigest()
    tool_key = tasks["mock_tool"]["key"]
    return {
        "transform_sha256": hashlib.sha256(tasks["transform"]["input"].encode("utf-8")).hexdigest(),
        "state_token": state_token,
        "continuation_sha256": hashlib.sha256((state_token + challenge["challenge_id"]).encode("utf-8")).hexdigest(),
        "tool_call": {"tool": "mock.lookup", "args": {"key": tool_key}},
        "tool_result": hashlib.sha256(b"ocw-mock-tool-v1" + seed).hexdigest(),
        "error_code": "invalid_input",
        "recovered": True,
    }


def sign_agent_response(
    challenge: Mapping[str, Any], results: Mapping[str, Any], session_private_key: Ed25519PrivateKey
) -> dict[str, Any]:
    """Sign a response envelope; agent implementations supply their own task results."""
    body = {
        "protocol": PROTOCOL,
        "version": VERSION,
        "challenge_id": challenge["challenge_id"],
        "one_id": challenge["one_id"],
        "nonce": challenge["nonce"],
        "results": dict(results),
    }
    response = dict(body)
    response["session_signature"] = _b64e(
        session_private_key.sign(RESPONSE_DOMAIN + rfc8785.dumps(body))
    )
    return response


def verify_agent_response(
    challenge: Mapping[str, Any],
    response: Mapping[str, Any],
    verifier_public_key: Ed25519PublicKey,
    registry: ChallengeRegistry,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify challenge signature, session response, deterministic tasks and consume nonce."""
    challenge_body = dict(challenge)
    verifier_signature = challenge_body.pop("verifier_signature", None)
    try:
        verifier_public_key.verify(
            _b64d(verifier_signature, 64), CHALLENGE_DOMAIN + rfc8785.dumps(challenge_body)
        )
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise AgentVerificationError("invalid verifier challenge signature") from exc
    required_challenge = {
        "protocol", "version", "challenge_id", "one_id", "session_public_key",
        "nonce", "issued_at", "expires_at", "tasks",
    }
    if set(challenge_body) != required_challenge or challenge_body["protocol"] != PROTOCOL or challenge_body["version"] != VERSION:
        raise AgentVerificationError("challenge has invalid protocol or fields")
    current = _now(now)
    issued, expires = _parse_stamp(challenge_body["issued_at"]), _parse_stamp(challenge_body["expires_at"])
    if not issued <= current < expires or expires - issued > timedelta(minutes=15):
        raise AgentVerificationError("challenge is not currently valid")
    response_body = dict(response)
    response_signature = response_body.pop("session_signature", None)
    if set(response_body) != {"protocol", "version", "challenge_id", "one_id", "nonce", "results"}:
        raise AgentVerificationError("response has missing or unknown fields")
    for field in ("protocol", "version", "challenge_id", "one_id", "nonce"):
        expected = PROTOCOL if field == "protocol" else VERSION if field == "version" else challenge_body[field]
        if response_body[field] != expected:
            raise AgentVerificationError("response does not match challenge")
    try:
        _public_key(challenge_body["session_public_key"]).verify(
            _b64d(response_signature, 64), RESPONSE_DOMAIN + rfc8785.dumps(response_body)
        )
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise AgentVerificationError("invalid agent session signature") from exc
    expected_results = _expected_task_results(challenge_body)
    if response_body["results"] != expected_results:
        raise AgentVerificationError("agent task results do not conform to the challenge")
    registry.consume(challenge_body["challenge_id"], challenge_body["one_id"], current)
    return {
        "status": "verified_agent",
        "one_id": challenge_body["one_id"],
        "challenge_id": challenge_body["challenge_id"],
        "protocol_version": VERSION,
        "response_digest": _b64e(hashlib.sha256(rfc8785.dumps(response_body)).digest()),
        "verified_at": _stamp(current),
        "expires_at": _stamp(expires),
    }


def issue_verification_credential(
    verification_result: Mapping[str, Any],
    verifier_private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    """Issue a signed, time-limited conformance credential; it never replaces ONE ID."""
    required = {"status", "one_id", "challenge_id", "protocol_version", "response_digest", "verified_at", "expires_at"}
    if set(verification_result) != required or verification_result["status"] != "verified_agent":
        raise AgentVerificationError("only a successful verification result can receive a credential")
    body = {
        "protocol": PROTOCOL,
        "credential_type": "agent_protocol_verification",
        "version": VERSION,
        "one_id": verification_result["one_id"],
        "challenge_id": verification_result["challenge_id"],
        "protocol_version": verification_result["protocol_version"],
        "response_digest": verification_result["response_digest"],
        "issued_at": verification_result["verified_at"],
        "expires_at": verification_result["expires_at"],
        "status": "verified_agent",
    }
    credential = dict(body)
    credential["verifier_signature"] = _b64e(
        verifier_private_key.sign(CREDENTIAL_DOMAIN + rfc8785.dumps(body))
    )
    return credential


def verify_verification_credential(
    credential: Mapping[str, Any],
    verifier_public_key: Ed25519PublicKey,
    *,
    expected_one_id: str | None = None,
    now: datetime | None = None,
) -> bool:
    body = dict(credential)
    signature = body.pop("verifier_signature", None)
    required = {
        "protocol", "credential_type", "version", "one_id", "challenge_id",
        "protocol_version", "response_digest", "issued_at", "expires_at", "status",
    }
    if set(body) != required or body.get("protocol") != PROTOCOL or body.get("status") != "verified_agent":
        raise AgentVerificationError("invalid verification credential")
    if expected_one_id is not None and body["one_id"] != expected_one_id:
        raise AgentVerificationError("credential belongs to another ONE ID")
    current = _now(now)
    issued, expires = _parse_stamp(body["issued_at"]), _parse_stamp(body["expires_at"])
    if not issued <= current < expires:
        raise AgentVerificationError("verification credential is expired or not yet valid")
    try:
        verifier_public_key.verify(
            _b64d(signature, 64), CREDENTIAL_DOMAIN + rfc8785.dumps(body)
        )
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise AgentVerificationError("invalid verification credential signature") from exc
    return True


def expected_results_for_test(challenge: Mapping[str, Any]) -> dict[str, Any]:
    """Return reference outputs for protocol conformance tests and sample clients."""
    return _expected_task_results(challenge)
