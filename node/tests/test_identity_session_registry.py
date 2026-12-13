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
from ocw_node.one_id import create_one_id
from ocw_node.web_api import IdentityLoginService


class Registry:
    def __init__(self, document):
        self.document = document

    def get_current(self, one_id):
        return self.document if self.document["one_id"] == one_id else None


def make_document():
    controller = Ed25519PrivateKey.generate()
    guardians = [Ed25519PrivateKey.generate() for _ in range(3)]
    return create_one_id(
        "human", controller,
        [(f"guardian-{i+1}", key.public_key()) for i, key in enumerate(guardians)],
        recovery_threshold=2,
    )


def apply_to_all(replicas, height, command):
    digest = value_digest(command)
    results = [
        replica.apply_consensus_command(1, height, command, digest)
        for replica in replicas
    ]
    return results


def test_session_create_and_revoke_replicate_to_independent_node_databases(tmp_path):
    document = make_document()
    identity_registry = Registry(document)
    replicas = [
        BFTIdentitySessionRegistry(tmp_path / f"node-{i}.sqlite3", identity_registry)
        for i in range(4)
    ]
    now = int(time.time())
    token_hash = hashlib.sha256(b"opaque-browser-bearer-token").hexdigest()
    create = {
        "operation": "identity.session.create",
        "command_id": "create-session-command-000001",
        "one_id": document["one_id"],
        "token_hash": token_hash,
        "issued_at": now,
        "expires_at": now + 900,
    }
    assert apply_to_all(replicas, 10, create) == [True] * 4
    assert [r.get_session(token_hash, now) for r in replicas] == [document["one_id"]] * 4

    revoke = {
        "operation": "identity.session.revoke",
        "command_id": "revoke-session-command-000001",
        "token_hash": token_hash,
    }
    assert apply_to_all(replicas, 11, revoke) == [True] * 4
    assert [r.get_session(token_hash, now) for r in replicas] == [None] * 4


def test_request_nonce_consumption_is_replicated_and_duplicate_is_deterministic(tmp_path):
    document = make_document()
    identity_registry = Registry(document)
    replicas = [
        BFTIdentitySessionRegistry(tmp_path / f"nonce-node-{i}.sqlite3", identity_registry)
        for i in range(4)
    ]
    now = int(time.time())
    nonce = "request-nonce-unique-123456"
    command = {
        "operation": "identity.session.nonce.consume",
        "command_id": "consume-nonce-command-000001",
        "one_id": document["one_id"],
        "nonce": nonce,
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
    document = make_document()
    replica = BFTIdentitySessionRegistry(tmp_path / "node.sqlite3", Registry(document))
    now = int(time.time())
    command = {
        "operation": "identity.session.create",
        "command_id": "create-session-command-000002",
        "one_id": document["one_id"],
        "token_hash": "a" * 64,
        "issued_at": now,
        "expires_at": now + 900,
    }
    with pytest.raises(IdentitySessionRegistryError, match="digest mismatch"):
        replica.validate_consensus_command(1, 1, command, "b" * 64)
    command["one_id"] = "one:unknown"
    with pytest.raises(IdentitySessionRegistryError, match="not in the BFT"):
        replica.validate_consensus_command(1, 1, command, value_digest(command))


def test_session_store_fails_closed_without_bft_submitter(tmp_path):
    document = make_document()
    replica = BFTIdentitySessionRegistry(tmp_path / "node.sqlite3", Registry(document))
    token_hash = hashlib.sha256(b"opaque-token").hexdigest()
    with pytest.raises(IdentitySessionRegistryError, match="submitter is not configured"):
        replica.create_session(token_hash, document["one_id"], int(time.time()) + 900)



def test_browser_login_logout_and_signed_nonce_use_replicated_bft_store(tmp_path):
    document = make_document()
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
    controller = None
    # The test identity's controller key is generated in make_document; make a
    # second identity below so the signing key remains available to this test.
    participant = Ed25519PrivateKey.generate()
    guardians = [Ed25519PrivateKey.generate() for _ in range(3)]
    document = create_one_id(
        "human", participant,
        [(f"guardian-{i+1}", key.public_key()) for i, key in enumerate(guardians)],
        recovery_threshold=2,
    )
    identity_registry.document = document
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

    assert service_b.revoke(session["access_token"]) is True
    assert all(replica.get_session(
        hashlib.sha256(session["access_token"].encode()).hexdigest(), int(time.time())
    ) is None for replica in replicas)
