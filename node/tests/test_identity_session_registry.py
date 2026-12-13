from __future__ import annotations

import base64
import hashlib
import time

import rfc8785

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.bft import value_digest
from ocw_node.identity_session_registry import (
    BFTIdentitySessionRegistry, IdentitySessionRegistryError,
)
from ocw_node.one_id import create_one_id, create_recovery_approvals, recover_one_id
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.web_api import IdentityLoginService


class Registry:
    def __init__(self, document):
        self.document = document

    def get_current(self, one_id):
        return self.document if self.document["one_id"] == one_id else None


def make_document():
    controller = Ed25519PrivateKey.generate()
    guardians = [Ed25519PrivateKey.generate() for _ in range(3)]
    document = create_one_id(
        "human", controller,
        [(f"guardian-{i+1}", key.public_key()) for i, key in enumerate(guardians)],
        recovery_threshold=2,
    )
    return document, controller, guardians


def login_proof(document, controller, now):
    challenge = {
        "domain": "OCW-ONE-ID-LOGIN-V1",
        "one_id": document["one_id"],
        "nonce": "login-challenge-nonce-0123456789",
        "issued_at": now,
        "expires_at": now + 120,
    }
    signature = base64.urlsafe_b64encode(
        controller.sign(IdentityLoginService.DOMAIN + rfc8785.dumps(challenge))
    ).rstrip(b"=").decode("ascii")
    return challenge, signature


def signed_request_proof(document, controller, nonce, now):
    body = {"operation": "profile.read"}
    body_hash = base64.urlsafe_b64encode(
        hashlib.sha256(rfc8785.dumps(body)).digest()
    ).rstrip(b"=").decode("ascii")
    request = {
        "one_id": document["one_id"], "method": "POST",
        "path": "/v1/identity/request/verify", "body_sha256": body_hash,
        "timestamp": now, "nonce": nonce,
    }
    signature = base64.urlsafe_b64encode(
        controller.sign(IdentityLoginService.REQUEST_DOMAIN + rfc8785.dumps(request))
    ).rstrip(b"=").decode("ascii")
    return request, signature



def revoke_proof(document, controller, token, now):
    statement = {
        "one_id": document["one_id"],
        "token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        "timestamp": now,
        "nonce": "revoke-proof-nonce-0123456789",
    }
    signature = base64.urlsafe_b64encode(
        controller.sign(
            b"OCW-ONE-ID-SESSION-REVOKE-V1\n" + rfc8785.dumps(statement))
    ).rstrip(b"=").decode("ascii")
    return statement, signature


def apply_to_all(replicas, height, command):
    digest = value_digest(command)
    results = [
        replica.apply_consensus_command(1, height, command, digest)
        for replica in replicas
    ]
    return results


def test_session_create_and_revoke_replicate_to_independent_node_databases(tmp_path):
    document, controller, _guardians = make_document()
    identity_registry = Registry(document)
    replicas = [
        BFTIdentitySessionRegistry(tmp_path / f"node-{i}.sqlite3", identity_registry)
        for i in range(4)
    ]
    now = int(time.time())
    token_hash = hashlib.sha256(b"opaque-browser-bearer-token").hexdigest()
    challenge, controller_signature = login_proof(document, controller, now)
    create = {
        "operation": "identity.session.create",
        "command_id": "create-session-command-000001",
        "one_id": document["one_id"],
        "token_hash": token_hash,
        "controller_public_key": document["controller"]["public_key"],
        "challenge": challenge,
        "controller_signature": controller_signature,
        "issued_at": now,
        "expires_at": now + 900,
    }
    assert apply_to_all(replicas, 10, create) == [True] * 4
    assert [r.get_session(token_hash, now) for r in replicas] == [document["one_id"]] * 4

    revoke_statement, revoke_signature = revoke_proof(
        document, controller, "opaque-browser-bearer-token", now)
    revoke = {
        "operation": "identity.session.revoke",
        "command_id": "revoke-session-command-000001",
        "token_hash": token_hash,
        "one_id": document["one_id"],
        "statement": revoke_statement,
        "signature": revoke_signature,
    }
    assert apply_to_all(replicas, 11, revoke) == [True] * 4
    assert [r.get_session(token_hash, now) for r in replicas] == [None] * 4


def test_request_nonce_consumption_is_replicated_and_duplicate_is_deterministic(tmp_path):
    document, controller, _guardians = make_document()
    identity_registry = Registry(document)
    replicas = [
        BFTIdentitySessionRegistry(tmp_path / f"nonce-node-{i}.sqlite3", identity_registry)
        for i in range(4)
    ]
    now = int(time.time())
    nonce = "request-nonce-unique-123456"
    request, request_signature = signed_request_proof(document, controller, nonce, now)
    command = {
        "operation": "identity.session.nonce.consume",
        "command_id": "consume-nonce-command-000001",
        "one_id": document["one_id"],
        "nonce": nonce,
        "request": request,
        "signature": request_signature,
        "issued_at": now,
        "expires_at": now + 120,
    }
    assert apply_to_all(replicas, 20, command) == [True] * 4
    duplicate = {**command, "command_id": "consume-nonce-command-000002"}
    assert apply_to_all(replicas, 21, duplicate) == [False] * 4
    assert [r.command_result(duplicate["command_id"]) for r in replicas] == [
        "rejected_replay"
    ] * 4


def test_session_commands_reject_bad_digest_and_unregistered_identity(tmp_path):
    document, controller, _guardians = make_document()
    replica = BFTIdentitySessionRegistry(tmp_path / "node.sqlite3", Registry(document))
    now = int(time.time())
    challenge, controller_signature = login_proof(document, controller, now)
    command = {
        "operation": "identity.session.create",
        "command_id": "create-session-command-000002",
        "one_id": document["one_id"],
        "token_hash": "a" * 64,
        "controller_public_key": document["controller"]["public_key"],
        "challenge": challenge,
        "controller_signature": controller_signature,
        "issued_at": now,
        "expires_at": now + 900,
    }
    with pytest.raises(IdentitySessionRegistryError, match="digest mismatch"):
        replica.validate_consensus_command(1, 1, command, "b" * 64)
    command["one_id"] = "one:unknown"
    command["challenge"] = {**challenge, "one_id": "one:unknown"}
    with pytest.raises(IdentitySessionRegistryError, match="not in the BFT"):
        replica.validate_consensus_command(1, 1, command, value_digest(command))


def test_bft_registry_verifies_login_and_signed_request_signatures(tmp_path):
    document, controller, _guardians = make_document()
    registry = BFTIdentitySessionRegistry(
        tmp_path / "proof-registry.sqlite3", Registry(document))
    now = int(time.time())
    challenge, login_signature = login_proof(document, controller, now)
    login_command = {
        "operation": "identity.session.create",
        "command_id": "forged-login-proof-command-0001",
        "one_id": document["one_id"],
        "token_hash": "b" * 64,
        "controller_public_key": document["controller"]["public_key"],
        "challenge": challenge,
        "controller_signature": login_signature,
        "issued_at": now,
        "expires_at": now + 900,
    }
    forged_login = {**login_command, "controller_signature": base64.urlsafe_b64encode(
        b"\x00" * 64).rstrip(b"=").decode("ascii")}
    with pytest.raises(IdentitySessionRegistryError, match="signature is invalid"):
        registry.validate_consensus_command(1, 1, forged_login, value_digest(forged_login))

    request, request_signature = signed_request_proof(
        document, controller, "forged-request-nonce-012345", now)
    request_command = {
        "operation": "identity.session.nonce.consume",
        "command_id": "forged-request-proof-command-0001",
        "one_id": document["one_id"],
        "nonce": request["nonce"],
        "request": request,
        "signature": request_signature,
        "issued_at": now,
        "expires_at": now + 120,
    }
    forged_request = {**request_command, "signature": base64.urlsafe_b64encode(
        b"\x00" * 64).rstrip(b"=").decode("ascii")}
    with pytest.raises(IdentitySessionRegistryError, match="signature is invalid"):
        registry.validate_consensus_command(1, 2, forged_request, value_digest(forged_request))


def test_session_store_fails_closed_without_bft_submitter(tmp_path):
    document, _controller, _guardians = make_document()
    replica = BFTIdentitySessionRegistry(tmp_path / "node.sqlite3", Registry(document))
    token_hash = hashlib.sha256(b"opaque-token").hexdigest()
    with pytest.raises(IdentitySessionRegistryError, match="submitter is not configured"):
        replica.create_session(token_hash, document["one_id"], int(time.time()) + 900)



def test_browser_login_logout_and_signed_nonce_use_replicated_bft_store(tmp_path):
    document, participant, guardians = make_document()
    identity_registry = Registry(document)
    replicas = [
        BFTIdentitySessionRegistry(tmp_path / f"auth-node-{i}.sqlite3", identity_registry)
        for i in range(4)
    ]
    next_height = 1

    def commit(command):
        nonlocal next_height
        digest = value_digest(command)
        results = [
            replica.apply_consensus_command(1, next_height, command, digest)
            for replica in replicas
        ]
        next_height += 1
        return {"status": "finalized", "epoch": 1, "height": next_height - 1,
                "applied": results}

    for replica in replicas:
        replica.submitter = commit

    service_a = IdentityLoginService(identity_registry, session_store=replicas[0])
    issued = service_a.create_challenge(document["one_id"])
    signature = base64.urlsafe_b64encode(
        participant.sign(IdentityLoginService.DOMAIN + rfc8785.dumps(issued["challenge"]))
    ).rstrip(b"=").decode("ascii")
    session = service_a.verify_challenge(issued["challenge_id"], signature)

    service_b = IdentityLoginService(identity_registry, session_store=replicas[1])
    assert service_b.authenticate(session["access_token"]) == document["one_id"]
    body = {"operation": "profile.read"}
    timestamp = int(time.time())
    nonce = "shared-bft-nonce-0123456789"
    body_hash = base64.urlsafe_b64encode(
        hashlib.sha256(rfc8785.dumps(body)).digest()
    ).rstrip(b"=").decode("ascii")
    signed = {
        "one_id": document["one_id"], "method": "POST",
        "path": "/v1/identity/request/verify", "body_sha256": body_hash,
        "timestamp": timestamp, "nonce": nonce,
    }
    request_signature = base64.urlsafe_b64encode(
        participant.sign(IdentityLoginService.REQUEST_DOMAIN + rfc8785.dumps(signed))
    ).rstrip(b"=").decode("ascii")
    service_b.verify_signed_request(
        document["one_id"], "POST", "/v1/identity/request/verify",
        body, timestamp, nonce, request_signature)
    with pytest.raises(PermissionError, match="replay"):
        service_b.verify_signed_request(
            document["one_id"], "POST", "/v1/identity/request/verify",
            body, timestamp, nonce, request_signature)

    revoke_statement, revoke_signature = revoke_proof(
        document, participant, session["access_token"], int(time.time()))
    assert service_b.revoke(
        session["access_token"], revoke_statement, revoke_signature) is True
    assert all(replica.get_session(
        hashlib.sha256(session["access_token"].encode()).hexdigest(), int(time.time())
    ) is None for replica in replicas)



def test_controller_transition_revokes_sessions_and_rejects_stale_login_challenge(tmp_path):
    controller = Ed25519PrivateKey.generate()
    guardians = [Ed25519PrivateKey.generate() for _ in range(3)]
    document = create_one_id(
        "human", controller,
        [(f"guardian-{i+1}", key.public_key()) for i, key in enumerate(guardians)],
        recovery_threshold=2,
    )
    registry = SQLiteRegistry(tmp_path / "transition-registry.sqlite3")
    registry.register_genesis(document)
    session_store = BFTIdentitySessionRegistry(registry.database, registry)
    now = int(time.time())
    token_hash = hashlib.sha256(b"controller-bound-session").hexdigest()
    challenge, controller_signature = login_proof(document, controller, now)
    create_command = {
        "operation": "identity.session.create",
        "command_id": "controller-bound-session-create-0001",
        "one_id": document["one_id"],
        "token_hash": token_hash,
        "controller_public_key": document["controller"]["public_key"],
        "challenge": challenge,
        "controller_signature": controller_signature,
        "issued_at": now,
        "expires_at": now + 900,
    }
    session_store.apply_consensus_command(7, 0, create_command, value_digest(create_command))

    auth = IdentityLoginService(registry, session_store=session_store)
    challenge = auth.create_challenge(document["one_id"])
    replacement_controller = Ed25519PrivateKey.generate()
    request_id = "recovery-transition-request-012345"
    issued_at = document["created_at"]
    approvals = create_recovery_approvals(
        document, replacement_controller.public_key(),
        {"guardian-1": guardians[0], "guardian-3": guardians[2]},
        request_id, issued_at,
    )
    recovered = recover_one_id(
        document, replacement_controller, approvals, request_id, issued_at)
    transition = {
        "operation": "identity.transition",
        "document": recovered,
        "request_id": request_id,
    }
    registry.apply_consensus_command(7, 1, transition, value_digest(transition))

    assert session_store.get_session(token_hash, now) is None
    stale_signature = base64.urlsafe_b64encode(
        controller.sign(IdentityLoginService.DOMAIN + rfc8785.dumps(challenge["challenge"]))
    ).rstrip(b"=").decode("ascii")
    with pytest.raises(PermissionError, match="identity_controller_changed"):
        auth.verify_challenge(challenge["challenge_id"], stale_signature)
