from __future__ import annotations

import hashlib
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.bft import value_digest
from ocw_node.identity_session_registry import (
    BFTIdentitySessionRegistry, IdentitySessionRegistryError,
)
from ocw_node.one_id import create_one_id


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
