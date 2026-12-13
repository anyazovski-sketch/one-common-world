"""TLS network layer and quorum credentials for OCW AI-agent verification.

This is a deployable reference service: HTTPS is mandatory, each verifier has
an independent Ed25519 key and replay database, and credentials require a
configured quorum of distinct verifier attestations. It is not a substitute
for an audited production PKI, HSM custody, or BFT consensus integration.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sqlite3
import ssl
import threading
import urllib.error
import urllib.request
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping
from urllib.parse import quote, unquote, urlsplit

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .ai_agent_verification import (
    CREDENTIAL_DOMAIN, RESPONSE_DOMAIN, SESSION_DOMAIN, AgentVerificationError, ChallengeRegistry,
    _b64d, _b64e, _now, _parse_stamp, _public_key, _public_text, _stamp,
    issue_agent_challenge, verify_agent_response,
)
from .one_id import verify_one_id

ATTESTATION_DOMAIN = b"OCW-AI-AGENT-ATTESTATION-V1\n"
REVOCATION_DOMAIN = b"OCW-AI-AGENT-REVOCATION-V1\n"
NETWORK_CREDENTIAL_DOMAIN = b"OCW-AI-AGENT-NETWORK-CREDENTIAL-V1\n"
MAX_BODY_BYTES = 1_048_576


class AgentNetworkError(ValueError):
    """Network verifier configuration, transport, quorum, or credential error."""


def _json_bytes(value: Mapping[str, Any]) -> bytes:
    return rfc8785.dumps(dict(value))


def _verify_session_binding(identity, challenge, session_binding):
    binding = dict(session_binding)
    signature = binding.pop("controller_signature", None)
    required = {"protocol", "version", "one_id", "challenge_id", "session_public_key"}
    if set(binding) != required:
        raise AgentNetworkError("session binding has missing or unknown fields")
    if (binding["one_id"] != identity["one_id"] or
        binding["one_id"] != challenge["one_id"] or
        binding["challenge_id"] != challenge["challenge_id"] or
        binding["session_public_key"] != challenge["session_public_key"]):
        raise AgentNetworkError("session binding does not match the challenge")
    if binding["protocol"] != "ocw-ai-agent-verification" or binding["version"] != "1":
        raise AgentNetworkError("unsupported session binding protocol")
    try:
        _public_key(identity["controller"]["public_key"]).verify(
            _b64d(signature, 64), SESSION_DOMAIN + rfc8785.dumps(binding)
        )
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise AgentNetworkError("invalid ONE ID controller session-binding signature") from exc


def _network_stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


class NetworkStore:
    """Durable local verifier state: challenges, attestations, credentials and revocations."""

    def __init__(self, path: str):
        self.path = str(path)
        with closing(self.connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS network_challenges (
                    challenge_id TEXT PRIMARY KEY, one_id TEXT NOT NULL,
                    challenge_json BLOB NOT NULL, identity_json BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS verifier_attestations (
                    challenge_id TEXT NOT NULL, verifier_id TEXT NOT NULL,
                    attestation_json BLOB NOT NULL,
                    PRIMARY KEY(challenge_id, verifier_id)
                );
                CREATE TABLE IF NOT EXISTS agent_credentials (
                    one_id TEXT PRIMARY KEY, credential_json BLOB NOT NULL,
                    status TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_revocations (
                    one_id TEXT NOT NULL, credential_id TEXT NOT NULL,
                    statement_json BLOB NOT NULL, signature TEXT NOT NULL,
                    revoked_at TEXT NOT NULL, PRIMARY KEY(one_id,credential_id)
                );
                CREATE TABLE IF NOT EXISTS revocation_nonces (
                    nonce TEXT PRIMARY KEY, one_id TEXT NOT NULL
                );
            """)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def save_challenge(self, challenge, identity, registry):
        encoded = _json_bytes(challenge)
        identity_encoded = _json_bytes(identity)
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT challenge_json,identity_json FROM network_challenges WHERE challenge_id=?",
                (challenge["challenge_id"],),
            ).fetchone()
            if row:
                if bytes(row[0]) != encoded or bytes(row[1]) != identity_encoded:
                    db.rollback()
                    raise AgentNetworkError("challenge ID conflicts with existing session")
                db.commit()
                return
            registry.register(challenge["challenge_id"], challenge["one_id"], challenge["expires_at"])
            db.execute(
                "INSERT INTO network_challenges VALUES(?,?,?,?)",
                (challenge["challenge_id"], challenge["one_id"], encoded, identity_encoded),
            )
            db.commit()

    def get_challenge(self, challenge_id):
        with closing(self.connect()) as db:
            row = db.execute(
                "SELECT challenge_json,identity_json FROM network_challenges WHERE challenge_id=?",
                (challenge_id,),
            ).fetchone()
        if row is None:
            raise AgentNetworkError("unknown challenge")
        return json.loads(row[0]), json.loads(row[1])

    def save_attestation(self, attestation):
        with closing(self.connect()) as db:
            db.execute(
                "INSERT OR REPLACE INTO verifier_attestations VALUES(?,?,?)",
                (attestation["challenge_id"], attestation["verifier_id"], _json_bytes(attestation)),
            )

    def get_attestations(self, challenge_id):
        with closing(self.connect()) as db:
            rows = db.execute(
                "SELECT attestation_json FROM verifier_attestations WHERE challenge_id=? ORDER BY verifier_id",
                (challenge_id,),
            ).fetchall()
        return [json.loads(row[0]) for row in rows]

    def save_credential(self, credential):
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT credential_json FROM agent_credentials WHERE one_id=?",
                (credential["one_id"],),
            ).fetchone()
            if row is not None:
                current = json.loads(row[0])
                current_revision = current.get("credential_revision", 0)
                incoming_revision = credential.get("credential_revision", 0)
                if incoming_revision < current_revision:
                    db.rollback()
                    raise AgentNetworkError("stale credential revision rejected")
                if incoming_revision == current_revision:
                    if _json_bytes(current) == _json_bytes(credential):
                        db.commit()
                        return False
                    db.rollback()
                    raise AgentNetworkError("conflicting credential for an existing revision")
            db.execute(
                "INSERT INTO agent_credentials VALUES(?,?,?,?) "
                "ON CONFLICT(one_id) DO UPDATE SET credential_json=excluded.credential_json,"
                "status=excluded.status,updated_at=excluded.updated_at",
                (credential["one_id"], _json_bytes(credential), "active", credential["issued_at"]),
            )
            db.commit()
        return True

    def revoke(self, one_id, statement, signature, revoked_at):
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("INSERT INTO revocation_nonces VALUES(?,?)",
                           (statement["nonce"], one_id))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise AgentNetworkError("revocation statement has already been used") from exc
            db.execute(
                "INSERT INTO agent_revocations VALUES(?,?,?,?,?) "
                "ON CONFLICT(one_id,credential_id) DO UPDATE SET statement_json=excluded.statement_json,"
                "signature=excluded.signature,revoked_at=excluded.revoked_at",
                (one_id, statement["credential_id"], _json_bytes(statement), signature, revoked_at),
            )
            current = db.execute(
                "SELECT credential_json FROM agent_credentials WHERE one_id=?", (one_id,)
            ).fetchone()
            if current is not None and json.loads(current[0]).get("challenge_id") == statement["credential_id"]:
                db.execute(
                    "UPDATE agent_credentials SET status='revoked',updated_at=? WHERE one_id=?",
                    (revoked_at, one_id),
                )
            db.commit()

    def next_credential_revision(self, one_id):
        with closing(self.connect()) as db:
            row = db.execute(
                "SELECT credential_json FROM agent_credentials WHERE one_id=?", (one_id,)
            ).fetchone()
        if row is None:
            return 1
        return int(json.loads(row[0]).get("credential_revision", 0)) + 1

    def credential_status(self, one_id):
        with closing(self.connect()) as db:
            row = db.execute(
                "SELECT status,credential_json,updated_at FROM agent_credentials WHERE one_id=?",
                (one_id,),
            ).fetchone()
            latest_revocation = db.execute(
                "SELECT credential_id,revoked_at FROM agent_revocations WHERE one_id=? "
                "ORDER BY revoked_at DESC LIMIT 1", (one_id,),
            ).fetchone()
        if row is None:
            if latest_revocation:
                return {"one_id": one_id, "status": "revoked", "updated_at": latest_revocation[1]}
            return {"one_id": one_id, "status": "unknown"}
        credential = json.loads(row[1])
        if latest_revocation:
            if latest_revocation[0] == credential.get("challenge_id") or latest_revocation[1] >= row[2]:
                return {"one_id": one_id, "status": "revoked", "updated_at": latest_revocation[1]}
        return {"one_id": one_id, "status": row[0], "credential": credential, "updated_at": row[2]}


class HttpsJsonClient:
    """Small HTTPS-only JSON client with certificate and hostname verification."""

    def __init__(self, ca_file: str | None = None, timeout: float = 10.0):
        self.context = ssl.create_default_context(cafile=ca_file)
        self.timeout = timeout

    def request(self, base_url: str, method: str, path: str, payload=None):
        if not base_url.startswith("https://"):
            raise AgentNetworkError("verification network requires HTTPS; plaintext HTTP is forbidden")
        data = None if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(
            base_url.rstrip("/") + path, data=data, method=method,
            headers={"Accept": "application/json", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=self.timeout) as response:
                origin = urlsplit(base_url)
                final = urlsplit(response.geturl())
                if (final.scheme != "https" or final.hostname != origin.hostname or
                    final.port != origin.port):
                    raise AgentNetworkError("HTTPS redirect to a different or insecure origin was rejected")
                raw = response.read(MAX_BODY_BYTES + 1)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AgentNetworkError("HTTPS verifier request failed: " + str(exc)) from exc
        if len(raw) > MAX_BODY_BYTES:
            raise AgentNetworkError("verifier response exceeds size limit")
        try:
            result = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            raise AgentNetworkError("verifier returned invalid JSON") from exc
        if not isinstance(result, dict):
            raise AgentNetworkError("verifier response must be a JSON object")
        if "error" in result:
            raise AgentNetworkError(str(result["error"]))
        return result


class HttpsVerifierPeer:
    """Peer adapter used by a coordinator to obtain independent verifier attestations."""

    def __init__(self, verifier_id: str, base_url: str, client: HttpsJsonClient):
        self.verifier_id, self.base_url, self.client = verifier_id, base_url, client

    def attest(self, identity, challenge, response, session_binding):
        return self.client.request(
            self.base_url, "POST", "/v1/attestations",
            {"identity": identity, "challenge": challenge, "response": response,
             "session_binding": session_binding},
        )

    def publish_credential(self, credential):
        return self.client.request(self.base_url, "POST", "/v1/credentials", {"credential": credential})

    def revoke(self, request):
        return self.client.request(self.base_url, "POST", "/v1/revocations/replicate", request)


class HttpsAgentVerificationTransport:
    """HTTPS transport adapter for AgentVerificationClient.run_network()."""

    def __init__(self, base_url: str, identity: Mapping[str, Any], ca_file: str | None = None):
        self.base_url = base_url
        self.identity = dict(identity)
        self.session_binding = None
        self.client = HttpsJsonClient(ca_file)

    def request_challenge(self, session_binding):
        self.session_binding = dict(session_binding)
        return self.client.request(
            self.base_url, "POST", "/v1/challenges",
            {"identity": self.identity, "session_binding": dict(session_binding)},
        )

    def submit_response(self, challenge, response):
        return self.client.request(
            self.base_url, "POST", "/v1/responses",
            {"identity": self.identity, "challenge": dict(challenge), "response": dict(response),
             "session_binding": self.session_binding},
        )

    def credential_status(self):
        return self.client.request(self.base_url, "GET", "/v1/credentials/" + quote(self.identity["one_id"], safe=""))

    def revoke_credential(self, signed_request):
        return self.client.request(self.base_url, "POST", "/v1/revocations", signed_request)


class NetworkVerificationNode:
    """One independent verifier node. Each instance must use its own key and database."""

    def __init__(
        self,
        verifier_id: str,
        private_key: Ed25519PrivateKey,
        database: str,
        trusted_verifiers: Mapping[str, Ed25519PublicKey],
        *,
        quorum: int,
        peers: Mapping[str, HttpsVerifierPeer] | None = None,
        credential_ttl_seconds: int = 86400,
        coordinator_id: str | None = None,
    ):
        if not verifier_id or verifier_id not in trusted_verifiers:
            raise AgentNetworkError("local verifier ID must exist in the pinned verifier set")
        if _public_text(private_key.public_key()) != _public_text(trusted_verifiers[verifier_id]):
            raise AgentNetworkError("local private key does not match pinned verifier public key")
        if isinstance(quorum, bool) or not isinstance(quorum, int):
            raise AgentNetworkError("verifier quorum must be an integer")
        if len(trusted_verifiers) < 3:
            raise AgentNetworkError("verifier set requires at least three members")
        if len({_public_text(key) for key in trusted_verifiers.values()}) != len(trusted_verifiers):
            raise AgentNetworkError("each verifier ID must have a distinct Ed25519 public key")
        minimum_bft_quorum = (2 * len(trusted_verifiers)) // 3 + 1
        if quorum < minimum_bft_quorum or quorum > len(trusted_verifiers):
            raise AgentNetworkError("verifier quorum must be at least floor(2N/3)+1 for the pinned verifier set")
        if isinstance(credential_ttl_seconds, bool) or not isinstance(credential_ttl_seconds, int) or not 60 <= credential_ttl_seconds <= 31_536_000:
            raise AgentNetworkError("credential TTL must be between 60 seconds and one year")
        self.verifier_id = verifier_id
        self.coordinator_id = coordinator_id or sorted(trusted_verifiers)[0]
        if self.coordinator_id not in trusted_verifiers:
            raise AgentNetworkError("coordinator ID must be in the pinned verifier set")
        self.private_key = private_key
        self.trusted_verifiers = dict(trusted_verifiers)
        self.quorum = quorum
        self.peers = dict(peers or {})
        self.credential_ttl_seconds = credential_ttl_seconds
        self.store = NetworkStore(database)
        self.registry = ChallengeRegistry(database + ".challenges.sqlite")

    def _verify_challenge_signature(self, challenge):
        body = dict(challenge)
        signature = body.pop("verifier_signature", None)
        valid = False
        for key in self.trusted_verifiers.values():
            try:
                key.verify(_b64d(signature, 64), b"OCW-AI-AGENT-CHALLENGE-V1\n" + rfc8785.dumps(body))
                valid = True
                break
            except (InvalidSignature, ValueError, TypeError):
                continue
        if not valid:
            raise AgentNetworkError("challenge is not signed by a trusted verifier")

    def issue_challenge(self, identity, session_binding):
        if self.verifier_id != self.coordinator_id:
            raise AgentNetworkError("only the pinned coordinator may issue network challenges")
        if not verify_one_id(identity) or identity.get("participant_type") != "ai_agent":
            raise AgentNetworkError("a valid AI-agent ONE ID is required")
        challenge = issue_agent_challenge(
            identity, session_binding, self.private_key, self.registry
        )
        self.store.save_challenge(challenge, identity, _RegistryNoop())
        return challenge

    def register_challenge(self, identity, challenge):
        self._verify_challenge_signature(challenge)
        if not verify_one_id(identity) or identity.get("participant_type") != "ai_agent":
            raise AgentNetworkError("a valid AI-agent ONE ID is required")
        if identity["one_id"] != challenge.get("one_id"):
            raise AgentNetworkError("challenge and identity ONE ID differ")
        self.store.save_challenge(challenge, identity, self.registry)

    def attest(self, identity, challenge, response, session_binding):
        self.register_challenge(identity, challenge)
        _verify_session_binding(identity, challenge, session_binding)
        try:
            result = verify_agent_response(
                challenge, response,
                next(key for key in self.trusted_verifiers.values()
                     if self._signature_matches(challenge, key)),
                self.registry,
            )
        except (AgentVerificationError, StopIteration) as exc:
            raise AgentNetworkError("independent agent verification failed: " + str(exc)) from exc
        body = {
            "protocol": "ocw-agent-verifier-attestation",
            "version": "1",
            "verifier_id": self.verifier_id,
            "one_id": result["one_id"],
            "challenge_id": result["challenge_id"],
            "response_digest": result["response_digest"],
            "verified_at": _network_stamp(_now()),
            "status": "verified_agent",
        }
        attestation = dict(body)
        attestation["signature"] = _b64e(
            self.private_key.sign(ATTESTATION_DOMAIN + rfc8785.dumps(body))
        )
        self.store.save_attestation(attestation)
        return attestation

    @staticmethod
    def _signature_matches(challenge, key):
        body = dict(challenge)
        signature = body.pop("verifier_signature", None)
        try:
            key.verify(_b64d(signature, 64), b"OCW-AI-AGENT-CHALLENGE-V1\n" + rfc8785.dumps(body))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False

    def _verify_attestation(self, attestation, challenge, response_digest):
        body = dict(attestation)
        signature = body.pop("signature", None)
        verifier_id = body.get("verifier_id")
        key = self.trusted_verifiers.get(verifier_id)
        if key is None:
            raise AgentNetworkError("attestation signer is not in the pinned verifier set")
        required = {"protocol", "version", "verifier_id", "one_id", "challenge_id",
                    "response_digest", "verified_at", "status"}
        if set(body) != required or body["protocol"] != "ocw-agent-verifier-attestation" or body["version"] != "1":
            raise AgentNetworkError("malformed verifier attestation")
        if (body["one_id"] != challenge["one_id"] or
            body["challenge_id"] != challenge["challenge_id"] or
            body["response_digest"] != response_digest or body["status"] != "verified_agent"):
            raise AgentNetworkError("attestation does not certify this response")
        try:
            key.verify(_b64d(signature, 64), ATTESTATION_DOMAIN + rfc8785.dumps(body))
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise AgentNetworkError("invalid verifier attestation signature") from exc
        return verifier_id

    def submit_response(self, identity, challenge, response, session_binding):
        if self.verifier_id != self.coordinator_id:
            raise AgentNetworkError("only the pinned coordinator may finalize network credentials")
        local = self.attest(identity, challenge, response, session_binding)
        attestations = [local]
        for verifier_id, peer in self.peers.items():
            if verifier_id == self.verifier_id or verifier_id not in self.trusted_verifiers:
                continue
            try:
                attestations.append(peer.attest(identity, challenge, response, session_binding))
            except AgentNetworkError:
                continue
        accepted = {}
        for attestation in attestations:
            verifier_id = self._verify_attestation(
                attestation, challenge, local["response_digest"]
            )
            accepted[verifier_id] = attestation
        if len(accepted) < self.quorum:
            raise AgentNetworkError(
                f"verification quorum not reached: {len(accepted)}/{self.quorum} independent attestations"
            )
        now = _now()
        body = {
            "protocol": "ocw-agent-network-credential",
            "version": "1",
            "credential_type": "agent_protocol_verification",
            "one_id": identity["one_id"],
            "coordinator_id": self.verifier_id,
            "challenge_id": challenge["challenge_id"],
            "response_digest": local["response_digest"],
            "verifier_set": sorted(self.trusted_verifiers),
            "quorum": self.quorum,
            "attestations": [accepted[key] for key in sorted(accepted)],
            "issued_at": _network_stamp(now),
            "expires_at": _network_stamp(now + timedelta(seconds=self.credential_ttl_seconds)),
            "status": "verified_agent",
            "credential_revision": self.store.next_credential_revision(identity["one_id"]),
        }
        credential = dict(body)
        credential["coordinator_signature"] = _b64e(
            self.private_key.sign(NETWORK_CREDENTIAL_DOMAIN + rfc8785.dumps(body))
        )
        self.store.save_credential(credential)
        for peer in self.peers.values():
            try:
                peer.publish_credential(credential)
            except AgentNetworkError:
                continue
        return credential

    def verify_credential(self, credential, *, check_revocation=True):
        body = dict(credential)
        signature = body.pop("coordinator_signature", None)
        required = {"protocol", "version", "credential_type", "one_id", "coordinator_id", "challenge_id",
                    "response_digest", "verifier_set", "quorum", "attestations",
                    "issued_at", "expires_at", "status", "credential_revision"}
        if set(body) != required or body["protocol"] != "ocw-agent-network-credential" or body["status"] != "verified_agent":
            raise AgentNetworkError("invalid network credential fields")
        if body["coordinator_id"] != self.coordinator_id:
            raise AgentNetworkError("credential was issued by a non-designated coordinator")
        if isinstance(body["credential_revision"], bool) or not isinstance(body["credential_revision"], int) or body["credential_revision"] < 1:
            raise AgentNetworkError("invalid credential revision")
        if body["verifier_set"] != sorted(self.trusted_verifiers) or body["quorum"] != self.quorum:
            raise AgentNetworkError("credential verifier set or quorum differs from local trust configuration")
        coordinator_key = self.trusted_verifiers.get(body["coordinator_id"])
        if coordinator_key is None:
            raise AgentNetworkError("credential coordinator is not in the pinned verifier set")
        try:
            coordinator_key.verify(
                _b64d(signature, 64), NETWORK_CREDENTIAL_DOMAIN + rfc8785.dumps(body)
            )
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise AgentNetworkError("invalid coordinator credential signature") from exc
        now = _now()
        if not _parse_stamp(body["issued_at"]) <= now < _parse_stamp(body["expires_at"]):
            raise AgentNetworkError("network credential expired or not yet valid")
        accepted = set()
        for attestation in body["attestations"]:
            accepted.add(self._verify_attestation(attestation, {
                "one_id": body["one_id"], "challenge_id": body["challenge_id"]
            }, body["response_digest"]))
        if len(accepted) < self.quorum:
            raise AgentNetworkError("network credential does not contain verifier quorum")
        if check_revocation and self.store.credential_status(body["one_id"])["status"] == "revoked":
            raise AgentNetworkError("network credential has been revoked")
        return True

    def accept_credential(self, credential):
        """Verify and replicate a coordinator credential to this verifier node."""
        self.verify_credential(credential, check_revocation=False)
        self.store.save_credential(credential)
        if self.store.credential_status(credential["one_id"])["status"] == "revoked":
            raise AgentNetworkError("credential was revoked before replication completed")
        return {"one_id": credential["one_id"], "status": "active",
                "credential_revision": credential["credential_revision"]}

    def revoke(self, identity, statement, signature, *, propagate=True):
        if not verify_one_id(identity):
            raise AgentNetworkError("invalid ONE ID document")
        required = {"one_id", "credential_id", "reason_code", "issued_at", "nonce"}
        if set(statement) != required or statement["one_id"] != identity["one_id"]:
            raise AgentNetworkError("invalid revocation statement")
        if not isinstance(statement["credential_id"], str) or not statement["credential_id"]:
            raise AgentNetworkError("credential_id is required to revoke one credential")
        if not isinstance(statement["reason_code"], str) or not 1 <= len(statement["reason_code"]) <= 64:
            raise AgentNetworkError("invalid revocation reason code")
        if not isinstance(statement["nonce"], str) or len(statement["nonce"]) < 16:
            raise AgentNetworkError("revocation nonce must be fresh and unpredictable")
        issued = _parse_stamp(statement["issued_at"])
        if abs((_now() - issued).total_seconds()) > 300:
            raise AgentNetworkError("revocation statement is outside its five-minute validity window")
        try:
            _public_key(identity["controller"]["public_key"]).verify(
                _b64d(signature, 64), REVOCATION_DOMAIN + rfc8785.dumps(dict(statement))
            )
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise AgentNetworkError("revocation must be authorized by the ONE ID controller") from exc
        self.store.revoke(identity["one_id"], statement, signature, _network_stamp(_now()))
        propagated, failed = [], []
        request = {"identity": dict(identity), "statement": dict(statement), "signature": signature}
        if propagate:
            for verifier_id, peer in self.peers.items():
                try:
                    peer.revoke(request)
                    propagated.append(verifier_id)
                except AgentNetworkError:
                    failed.append(verifier_id)
        return {"one_id": identity["one_id"], "status": "revoked",
                "propagated_to": sorted(propagated), "propagation_pending": sorted(failed)}

    def credential_status(self, one_id):
        status = self.store.credential_status(one_id)
        if status.get("status") == "active":
            credential = status["credential"]
            if _now() >= _parse_stamp(credential["expires_at"]):
                return {"one_id": one_id, "status": "expired"}
            try:
                self.verify_credential(credential)
            except AgentNetworkError as exc:
                return {"one_id": one_id, "status": "invalid", "reason": str(exc)}
        return {key: value for key, value in status.items() if key != "credential"}


class _RegistryNoop:
    """Placeholder passed only when the challenge has already been registered."""
    def register(self, *args, **kwargs):
        return None


class AgentVerifierHttpServer:
    """TLS-only JSON API exposing challenge, response, attestation, revocation and status routes."""

    def __init__(self, node: NetworkVerificationNode, host="0.0.0.0", port=9443):
        self.node = node
        self.server = ThreadingHTTPServer((host, port), self._handler())
        self.server.daemon_threads = True

    def _handler(self):
        node = self.node

        class Handler(BaseHTTPRequestHandler):
            server_version = "OCWAgentVerifier/1"

            def log_message(self, fmt, *args):
                return

            def _send(self, status, value):
                raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

            def _read(self):
                length = self.headers.get("Content-Length", "")
                if not length.isdigit() or int(length) > MAX_BODY_BYTES:
                    raise AgentNetworkError("invalid or oversized request body")
                value = json.loads(self.rfile.read(int(length)))
                if not isinstance(value, dict):
                    raise AgentNetworkError("request body must be a JSON object")
                return value

            def do_POST(self):
                try:
                    body = self._read()
                    if self.path == "/v1/challenges":
                        result = node.issue_challenge(body["identity"], body["session_binding"])
                    elif self.path == "/v1/responses":
                        result = node.submit_response(body["identity"], body["challenge"], body["response"], body["session_binding"])
                    elif self.path == "/v1/attestations":
                        result = node.attest(body["identity"], body["challenge"], body["response"], body["session_binding"])
                    elif self.path == "/v1/credentials":
                        result = node.accept_credential(body["credential"])
                    elif self.path == "/v1/revocations":
                        result = node.revoke(body["identity"], body["statement"], body["signature"], propagate=True)
                    elif self.path == "/v1/revocations/replicate":
                        result = node.revoke(body["identity"], body["statement"], body["signature"], propagate=False)
                    else:
                        self._send(404, {"error": "not found"})
                        return
                    self._send(200, result)
                except (AgentNetworkError, AgentVerificationError, KeyError, ValueError) as exc:
                    self._send(400, {"error": str(exc)})
                except Exception:
                    self._send(500, {"error": "internal verifier error"})

            def do_GET(self):
                prefix = "/v1/credentials/"
                if not self.path.startswith(prefix):
                    self._send(404, {"error": "not found"})
                    return
                try:
                    one_id = unquote(self.path[len(prefix):])
                    if not one_id or len(one_id) > 256:
                        raise AgentNetworkError("invalid ONE ID path")
                    self._send(200, node.credential_status(one_id))
                except AgentNetworkError as exc:
                    self._send(400, {"error": str(exc)})

        return Handler

    def serve_forever(self, certfile: str, keyfile: str):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile, keyfile)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.server.serve_forever()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def connect_agent_to_network(identity, controller_private_key, trusted_verifiers, quorum, coordinator_id, base_url, ca_file=None):
    """Create an autonomous agent client and complete verification over HTTPS."""
    from .ai_agent_client import AgentVerificationClient
    coordinator_key = trusted_verifiers.get(coordinator_id)
    if coordinator_key is None:
        raise AgentNetworkError("coordinator ID is absent from the pinned verifier set")
    transport = HttpsAgentVerificationTransport(base_url, identity, ca_file)
    agent = AgentVerificationClient(identity, controller_private_key, coordinator_key)
    return agent.run_network(transport, trusted_verifiers, quorum, coordinator_id=coordinator_id)


def make_revocation_request(identity, controller_private_key, credential_id, reason_code="agent_requested"):
    """Build a controller-signed revocation statement; ONE ID itself remains intact."""
    if not verify_one_id(identity):
        raise AgentNetworkError("invalid ONE ID document")
    if _public_text(controller_private_key.public_key()) != identity["controller"]["public_key"]:
        raise AgentNetworkError("controller key does not control this ONE ID")
    statement = {
        "one_id": identity["one_id"],
        "credential_id": credential_id,
        "reason_code": reason_code,
        "issued_at": _network_stamp(_now()),
        "nonce": _b64e(secrets.token_bytes(24)),
    }
    signature = _b64e(
        controller_private_key.sign(REVOCATION_DOMAIN + rfc8785.dumps(statement))
    )
    return {"identity": dict(identity), "statement": statement, "signature": signature}


def verify_network_credential(credential, trusted_verifiers, quorum, *, expected_coordinator_id=None, now=None):
    """Offline verifier for a network credential, independent of the issuing node."""
    body = dict(credential)
    signature = body.pop("coordinator_signature", None)
    required = {"protocol", "version", "credential_type", "one_id", "coordinator_id", "challenge_id",
                "response_digest", "verifier_set", "quorum", "attestations",
                "issued_at", "expires_at", "status", "credential_revision"}
    if set(body) != required or body["protocol"] != "ocw-agent-network-credential" or body["status"] != "verified_agent":
        raise AgentNetworkError("invalid network credential")
    minimum_bft_quorum = (2 * len(trusted_verifiers)) // 3 + 1
    if isinstance(body["credential_revision"], bool) or not isinstance(body["credential_revision"], int) or body["credential_revision"] < 1:
        raise AgentNetworkError("invalid credential revision")
    if quorum < minimum_bft_quorum or body["verifier_set"] != sorted(trusted_verifiers) or body["quorum"] != quorum:
        raise AgentNetworkError("credential trust configuration mismatch")
    coordinator_id = body["coordinator_id"]
    if expected_coordinator_id is not None and coordinator_id != expected_coordinator_id:
        raise AgentNetworkError("credential was issued by an unexpected coordinator")
    coordinator_key = trusted_verifiers.get(coordinator_id)
    if coordinator_key is None:
        raise AgentNetworkError("coordinator key is not trusted")
    try:
        coordinator_key.verify(_b64d(signature, 64), NETWORK_CREDENTIAL_DOMAIN + rfc8785.dumps(body))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise AgentNetworkError("invalid network credential signature") from exc
    current = _now(now)
    if not _parse_stamp(body["issued_at"]) <= current < _parse_stamp(body["expires_at"]):
        raise AgentNetworkError("network credential expired or not yet valid")
    seen = set()
    for attestation in body["attestations"]:
        unsigned = dict(attestation)
        attestation_signature = unsigned.pop("signature", None)
        verifier_id = unsigned.get("verifier_id")
        expected_attestation_fields = {"protocol", "version", "verifier_id", "one_id", "challenge_id", "response_digest", "verified_at", "status"}
        if set(unsigned) != expected_attestation_fields:
            raise AgentNetworkError("malformed verifier attestation fields")
        key = trusted_verifiers.get(verifier_id)
        if key is None or verifier_id in seen:
            raise AgentNetworkError("unknown or duplicate verifier attestation")
        if (unsigned.get("one_id") != body["one_id"] or
            unsigned.get("challenge_id") != body["challenge_id"] or
            unsigned.get("response_digest") != body["response_digest"] or
            unsigned.get("status") != "verified_agent"):
            raise AgentNetworkError("attestation does not match credential")
        try:
            key.verify(_b64d(attestation_signature, 64), ATTESTATION_DOMAIN + rfc8785.dumps(unsigned))
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise AgentNetworkError("invalid verifier attestation") from exc
        seen.add(verifier_id)
    if len(seen) < quorum:
        raise AgentNetworkError("credential lacks independent verifier quorum")
    return True


def main():
    """Run a verifier node from a non-secret JSON config and encrypted local key vault."""
    import getpass
    from pathlib import Path
    from .one_id import decrypt_private_key

    parser = argparse.ArgumentParser(description="OCW TLS AI-agent verification node")
    parser.add_argument("--config", required=True, help="JSON configuration file")
    args = parser.parse_args()
    config = json.loads(Path(args.config).expanduser().read_text(encoding="utf-8"))
    required = {"verifier_id", "encrypted_private_key", "database", "trusted_verifiers",
                "quorum", "host", "port", "tls_certificate", "tls_private_key"}
    if not isinstance(config, dict) or set(config) - (required | {"peers", "ca_file", "credential_ttl_seconds", "coordinator_id"}):
        raise SystemExit("Verifier config contains missing or unknown fields")
    if not required.issubset(config):
        raise SystemExit("Verifier config is missing required fields")
    password = getpass.getpass("Verifier private-key vault passphrase: ")
    try:
        private_key = decrypt_private_key(
            Path(config["encrypted_private_key"]).expanduser().read_bytes(),
            password.encode("utf-8"),
        )
        trusted = {
            verifier_id: Ed25519PublicKey.from_public_bytes(_b64d(public_key, 32))
            for verifier_id, public_key in config["trusted_verifiers"].items()
        }
        client = HttpsJsonClient(config.get("ca_file"))
        peers = {
            item["verifier_id"]: HttpsVerifierPeer(item["verifier_id"], item["url"], client)
            for item in config.get("peers", [])
        }
        node = NetworkVerificationNode(
            config["verifier_id"], private_key, config["database"], trusted,
            quorum=config["quorum"], peers=peers,
            credential_ttl_seconds=config.get("credential_ttl_seconds", 86400),
            coordinator_id=config.get("coordinator_id"),
        )
        server = AgentVerifierHttpServer(node, config["host"], config["port"])
        server.serve_forever(config["tls_certificate"], config["tls_private_key"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise SystemExit("Verifier node could not start: " + str(exc)) from exc


if __name__ == "__main__":
    main()
