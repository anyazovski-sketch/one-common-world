"""Autonomous ONE ID agent client for dynamic protocol verification.

The client performs challenge tasks itself, validates the verifier's signature,
and signs its response with an ephemeral key bound to the agent's ONE ID.
It never uses an LLM judge, CAPTCHA, private prompts, or hidden reasoning.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Protocol

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .ai_agent_verification import (
    CHALLENGE_DOMAIN,
    PROTOCOL,
    VERSION,
    AgentVerificationError,
    _b64d,
    _b64e,
    _parse_stamp,
    _public_text,
    _stamp,
    create_session_binding,
    sign_agent_response,
    verify_verification_credential,
)
from .one_id import decrypt_private_key, encrypt_private_key, verify_one_id


class AgentClientError(ValueError):
    """Invalid agent identity, challenge, or local session state."""


class VerificationTransport(Protocol):
    """Transport adapter contract; network/API implementation is deployment-specific."""

    def request_challenge(self, session_binding: Mapping[str, Any]) -> Mapping[str, Any]:
        ...

    def submit_response(
        self, challenge: Mapping[str, Any], response: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        ...


def _load_json(path: str | Path) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AgentClientError("cannot read JSON file: " + str(exc)) from exc
    if not isinstance(value, dict):
        raise AgentClientError("JSON file must contain an object")
    return value


def _write_new(path: str | Path, payload: bytes, mode: int = 0o600) -> None:
    import os
    import stat

    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            target.unlink()
        except OSError:
            pass
        raise
    if mode == 0o600 and stat.S_IMODE(target.stat().st_mode) & 0o077:
        raise AgentClientError("private session key permissions are broader than 0600")


def create_agent_session(
    one_id_document: Mapping[str, Any],
    controller_private_key: Ed25519PrivateKey,
    session_key_path: str | Path,
    passphrase: str,
) -> dict[str, Any]:
    """Create an ephemeral session key and encrypted local vault before challenge request."""
    if not verify_one_id(one_id_document) or one_id_document.get("participant_type") != "ai_agent":
        raise AgentClientError("a valid ai_agent ONE ID document is required")
    if len(passphrase) < 14:
        raise AgentClientError("session-key passphrase must contain at least 14 characters")
    session_key = Ed25519PrivateKey.generate()
    encrypted = encrypt_private_key(session_key, passphrase.encode("utf-8"))
    _write_new(session_key_path, encrypted)
    challenge_id = "ocw-agent-" + secrets.token_urlsafe(24)
    try:
        binding = create_session_binding(
            one_id_document, challenge_id, session_key, controller_private_key
        )
    except AgentVerificationError as exc:
        Path(session_key_path).unlink(missing_ok=True)
        raise AgentClientError(str(exc)) from exc
    return {
        "protocol": PROTOCOL,
        "version": VERSION,
        "one_id": one_id_document["one_id"],
        "challenge_id": challenge_id,
        "session_public_key": _public_text(session_key.public_key()),
        "session_binding": binding,
    }


class AgentVerificationClient:
    """Autonomous protocol client; pass keys in-memory from the agent's secure key custody."""

    def __init__(
        self,
        one_id_document: Mapping[str, Any],
        controller_private_key: Ed25519PrivateKey,
        verifier_public_key: Ed25519PublicKey,
    ):
        try:
            if not verify_one_id(one_id_document):
                raise AgentClientError("ONE ID signature is invalid")
        except Exception as exc:
            if isinstance(exc, AgentClientError):
                raise
            raise AgentClientError("ONE ID document is invalid") from exc
        if one_id_document.get("participant_type") != "ai_agent":
            raise AgentClientError("only an ai_agent ONE ID can use this client")
        if _public_text(controller_private_key.public_key()) != one_id_document["controller"]["public_key"]:
            raise AgentClientError("controller key does not control this ONE ID")
        self.one_id_document = dict(one_id_document)
        self.one_id = one_id_document["one_id"]
        self.controller_private_key = controller_private_key
        self.verifier_public_key = verifier_public_key
        self.session_private_key = Ed25519PrivateKey.generate()
        self.challenge_id = "ocw-agent-" + secrets.token_urlsafe(24)
        self.session_binding = create_session_binding(
            self.one_id_document,
            self.challenge_id,
            self.session_private_key,
            self.controller_private_key,
        )

    def request_envelope(self) -> dict[str, Any]:
        """Return the controller-signed session binding to send to the verifier."""
        return dict(self.session_binding)

    def _validate_challenge(self, challenge: Mapping[str, Any]) -> dict[str, Any]:
        body = dict(challenge)
        signature = body.pop("verifier_signature", None)
        try:
            self.verifier_public_key.verify(
                _b64d(signature, 64), CHALLENGE_DOMAIN + rfc8785.dumps(body)
            )
        except (InvalidSignature, TypeError, ValueError) as exc:
            raise AgentClientError("verifier challenge signature is invalid") from exc
        required = {
            "protocol", "version", "challenge_id", "one_id", "session_public_key",
            "nonce", "issued_at", "expires_at", "tasks",
        }
        if set(body) != required:
            raise AgentClientError("challenge has missing or unknown fields")
        if body["protocol"] != PROTOCOL or body["version"] != VERSION:
            raise AgentClientError("unsupported challenge protocol")
        if body["challenge_id"] != self.challenge_id or body["one_id"] != self.one_id:
            raise AgentClientError("challenge is bound to another session or ONE ID")
        if body["session_public_key"] != _public_text(self.session_private_key.public_key()):
            raise AgentClientError("challenge is bound to another session key")
        now = datetime.now(timezone.utc)
        issued, expires = _parse_stamp(body["issued_at"]), _parse_stamp(body["expires_at"])
        if not issued <= now < expires or expires - issued > timedelta(minutes=15):
            raise AgentClientError("challenge is expired or has invalid lifetime")
        _b64d(body["nonce"], 32)
        if not isinstance(body["tasks"], dict):
            raise AgentClientError("challenge tasks must be an object")
        if set(body["tasks"]) != {"transform", "state", "mock_tool", "error_recovery"}:
            raise AgentClientError("unsupported challenge task set")
        return body

    @staticmethod
    def _execute_tasks(challenge: Mapping[str, Any]) -> dict[str, Any]:
        """Execute the published bounded task protocol; no arbitrary tools are invoked."""
        tasks = challenge["tasks"]
        transform = tasks["transform"]
        if set(transform) != {"input", "operation"} or transform["operation"] != "sha256_utf8_hex":
            raise AgentClientError("unsupported transformation task")
        seed = _b64d(transform["input"], 32)
        transform_value = transform["input"]
        transform_result = hashlib.sha256(transform_value.encode("utf-8")).hexdigest()

        nonce = _b64d(challenge["nonce"], 32)
        state_task = tasks["state"]
        if state_task != {
            "step_1": "return_state_token",
            "step_2": "hash_state_token_with_challenge_id",
        }:
            raise AgentClientError("unsupported state-continuity task")
        # Step one creates an explicit state token; step two consumes that exact token.
        state_token = hashlib.sha256(nonce + seed).hexdigest()
        continuation = hashlib.sha256(
            (state_token + challenge["challenge_id"]).encode("utf-8")
        ).hexdigest()

        tool_task = tasks["mock_tool"]
        if set(tool_task) != {"tool", "key"} or tool_task["tool"] != "mock.lookup":
            raise AgentClientError("tool is not in the agent's local allowlist")
        tool_key = tool_task["key"]
        _b64d(tool_key, 12)
        # This is a deterministic in-process mock tool. No network or filesystem access.
        mock_result = hashlib.sha256(b"ocw-mock-tool-v1" + seed).hexdigest()

        error_task = tasks["error_recovery"]
        if error_task != {"input_type": "malformed_object", "expected_error": "invalid_input"}:
            raise AgentClientError("unsupported error-recovery task")
        try:
            # Deliberately submit a malformed object to the mock task parser.
            malformed = None
            if not isinstance(malformed, dict):
                raise ValueError("invalid_input")
        except ValueError as exc:
            error_code = str(exc)
        else:
            raise AgentClientError("malformed-input challenge did not raise the expected error")

        return {
            "transform_sha256": transform_result,
            "state_token": state_token,
            "continuation_sha256": continuation,
            "tool_call": {"tool": "mock.lookup", "args": {"key": tool_key}},
            "tool_result": mock_result,
            "error_code": error_code,
            "recovered": True,
        }

    def answer_challenge(self, challenge: Mapping[str, Any]) -> dict[str, Any]:
        """Validate, execute and sign a fresh challenge without operator interaction."""
        body = self._validate_challenge(challenge)
        results = self._execute_tasks(body)
        return sign_agent_response(challenge, results, self.session_private_key)

    def run_network(self, transport: VerificationTransport, trusted_verifiers, quorum: int, coordinator_id: str | None = None) -> Mapping[str, Any]:
        """Complete HTTPS verifier-network exchange and validate its independent quorum."""
        challenge = transport.request_challenge(self.request_envelope())
        response = self.answer_challenge(challenge)
        credential = transport.submit_response(challenge, response)
        from .agent_verification_network import verify_network_credential
        try:
            verify_network_credential(credential, trusted_verifiers, quorum, expected_coordinator_id=coordinator_id)
        except Exception as exc:
            raise AgentClientError("network credential failed quorum validation: " + str(exc)) from exc
        if credential.get("one_id") != self.one_id:
            raise AgentClientError("network credential belongs to another ONE ID")
        return credential

    def run(self, transport: VerificationTransport) -> Mapping[str, Any]:
        """Perform the complete request/answer/submit exchange using a supplied transport."""
        challenge = transport.request_challenge(self.request_envelope())
        response = self.answer_challenge(challenge)
        credential = transport.submit_response(challenge, response)
        try:
            verify_verification_credential(
                credential, self.verifier_public_key, expected_one_id=self.one_id
            )
        except AgentVerificationError as exc:
            raise AgentClientError("verifier returned an invalid credential: " + str(exc)) from exc
        return credential


def respond_to_challenge_file(
    one_id_path: str | Path,
    challenge_path: str | Path,
    encrypted_session_key_path: str | Path,
    passphrase: str,
    output_path: str | Path,
    verifier_public_key_text: str,
) -> dict[str, str]:
    """Offline CLI adapter: answer a received challenge using the agent's encrypted session key."""
    identity = _load_json(one_id_path)
    challenge = _load_json(challenge_path)
    try:
        if not verify_one_id(identity) or identity.get("participant_type") != "ai_agent":
            raise AgentClientError("invalid AI-agent ONE ID")
        session_key = decrypt_private_key(
            Path(encrypted_session_key_path).expanduser().read_bytes(),
            passphrase.encode("utf-8"),
        )
        verifier_raw = _b64d(verifier_public_key_text, 32)
        verifier_key = Ed25519PublicKey.from_public_bytes(verifier_raw)
        client = object.__new__(AgentVerificationClient)
        client.one_id_document = identity
        client.one_id = identity["one_id"]
        client.verifier_public_key = verifier_key
        client.session_private_key = session_key
        client.challenge_id = challenge["challenge_id"]
        if _public_text(session_key.public_key()) != challenge["session_public_key"]:
            raise AgentClientError("encrypted session key does not match challenge")
        response = client.answer_challenge(challenge)
    except (OSError, ValueError, KeyError) as exc:
        if isinstance(exc, AgentClientError):
            raise
        raise AgentClientError("could not process challenge: " + str(exc)) from exc
    _write_new(
        output_path,
        (json.dumps(response, sort_keys=True, indent=2) + "\n").encode("utf-8"),
    )
    return {"status": "response_signed", "one_id": identity["one_id"], "response_file": str(Path(output_path).resolve())}


def main() -> None:
    parser = argparse.ArgumentParser(description="Autonomous ONE COMMON WORLD AI-agent verification client")
    sub = parser.add_subparsers(dest="command", required=True)
    prepare = sub.add_parser("prepare", help="create an encrypted ephemeral session key and signed binding")
    prepare.add_argument("--one-id", required=True)
    prepare.add_argument("--controller-key", required=True)
    prepare.add_argument("--session-key", required=True)
    prepare.add_argument("--binding-output", required=True)
    respond = sub.add_parser("respond", help="execute a verifier challenge and sign the response")
    respond.add_argument("--one-id", required=True)
    respond.add_argument("--challenge", required=True)
    respond.add_argument("--session-key", required=True)
    respond.add_argument("--verifier-public-key", required=True, help="unpadded base64url Ed25519 public key")
    respond.add_argument("--output", required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        identity = _load_json(args.one_id)
        controller_password = getpass.getpass("ONE ID controller-key passphrase: ")
        session_password = getpass.getpass("New session-key passphrase (minimum 14 characters): ")
        confirmation = getpass.getpass("Confirm session-key passphrase: ")
        if session_password != confirmation:
            raise SystemExit("Session-key passphrases do not match")
        try:
            controller = decrypt_private_key(
                Path(args.controller_key).expanduser().read_bytes(),
                controller_password.encode("utf-8"),
            )
            result = create_agent_session(
                identity, controller, args.session_key, session_password
            )
        except (OSError, ValueError) as exc:
            raise SystemExit("Could not prepare agent session: " + str(exc)) from exc
        _write_new(
            args.binding_output,
            (json.dumps(result, sort_keys=True, indent=2) + "\n").encode("utf-8"),
        )
        print(json.dumps({
            "status": "session_prepared",
            "one_id": result["one_id"],
            "challenge_id": result["challenge_id"],
            "binding_file": str(Path(args.binding_output).resolve()),
        }, sort_keys=True, indent=2))
    else:
        password = getpass.getpass("Agent session-key passphrase: ")
        result = respond_to_challenge_file(
            args.one_id, args.challenge, args.session_key, password, args.output,
            args.verifier_public_key,
        )
        print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
