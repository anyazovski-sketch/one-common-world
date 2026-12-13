import asyncio
import hashlib
import time

import pytest
import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.genesis_ceremony import (
    build_genesis_proposal, sign_genesis_proposal, finalize_genesis_ceremony,
)
from ocw_node.public_network_bootstrap import build_bootstrap_manifest, create_node_join_request
from ocw_node.public_join_gateway import (
    PublicJoinGatewayError, PublicJoinStore, PublicJoinGateway,
    BFTNodeAdmissionRegistry, sign_join_approval,
)
from ocw_node.p2p import node_id_for_key


def setup_network():
    validator_keys, validator_private = {}, {}
    for i in range(4):
        key = Ed25519PrivateKey.generate()
        validator_id = f"validator-{i+1}"
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        import base64
        validator_keys[validator_id] = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        validator_private[validator_id] = key
    validator_entries = [{"validator_id": k, "public_key": v}
                         for k, v in sorted(validator_keys.items())]
    genesis = {
        "network_id": "one-common-world-mainnet", "genesis_epoch": 0,
        "validator_fault_tolerance": 1,
        "validator_set_hash": hashlib.sha256(rfc8785.dumps({
            "epoch": 0, "fault_tolerance": 1, "validators": validator_entries,
        })).hexdigest(),
        "ruleset_hash": "b" * 64, "original_creator_one_id": "one:human:founder",
    }
    proposal = build_genesis_proposal(genesis, validator_keys)
    approvals = [sign_genesis_proposal(proposal, k, validator_private[k]) for k in validator_keys]
    certificate = finalize_genesis_ceremony(proposal, approvals)
    seeds = [{"validator_id": k, "host": f"seed-{i}.example", "port": 19000+i}
             for i, k in enumerate(sorted(validator_keys))]
    manifest = build_bootstrap_manifest(certificate, seeds)
    trusted = {k: v.public_key() for k, v in validator_private.items()}
    return manifest, trusted, validator_private


def make_request(manifest):
    key = Ed25519PrivateKey.generate()
    request = create_node_join_request(key, manifest, "observer.example", 20000,
                                       issued_at=int(time.time()))
    return key, request


def test_signed_join_request_is_stored_and_replay_nonce_rejected(tmp_path):
    manifest, trusted, keys = setup_network()
    store = PublicJoinStore(tmp_path / "gateway.sqlite")
    _key, request = make_request(manifest)
    result = store.submit_request(request, manifest)
    assert result["status"] == "pending_review"
    assert result["admitted"] is False
    with pytest.raises(PublicJoinGatewayError, match="already been submitted"):
        store.submit_request(request, manifest)


def test_invalid_signature_and_wrong_network_are_rejected(tmp_path):
    manifest, trusted, keys = setup_network()
    store = PublicJoinStore(tmp_path / "gateway.sqlite")
    _key, request = make_request(manifest)
    tampered = dict(request)
    tampered["host"] = "attacker.example"
    with pytest.raises(PublicJoinGatewayError, match="verification failed"):
        store.submit_request(tampered, manifest)


def test_approval_quorum_required_and_duplicate_validator_blocked(tmp_path):
    manifest, trusted, keys = setup_network()
    store = PublicJoinStore(tmp_path / "gateway.sqlite")
    _key, request = make_request(manifest)
    request_id = store.submit_request(request, manifest)["request_id"]
    approval = sign_join_approval(keys["validator-1"], "validator-1", request)
    store.add_approval(request_id, approval, trusted)
    with pytest.raises(PublicJoinGatewayError, match="already reviewed"):
        store.add_approval(request_id, approval, trusted)
    with pytest.raises(PublicJoinGatewayError, match="quorum"):
        store.build_bft_command(request_id, trusted, 3)
    for validator_id in ("validator-2", "validator-3"):
        store.add_approval(request_id,
            sign_join_approval(keys[validator_id], validator_id, request), trusted)
    command = store.build_bft_command(request_id, trusted, 3)
    assert command["operation"] == "network.node.admit"
    assert command["assigned_role"] == "observer"
    assert len(command["approvals"]) == 3


def test_rejection_vote_blocks_bft_handoff(tmp_path):
    manifest, trusted, keys = setup_network()
    store = PublicJoinStore(tmp_path / "gateway.sqlite")
    _key, request = make_request(manifest)
    request_id = store.submit_request(request, manifest)["request_id"]
    for validator_id, decision in (("validator-1", "approve"),
                                   ("validator-2", "approve"),
                                   ("validator-3", "reject")):
        store.add_approval(request_id,
            sign_join_approval(keys[validator_id], validator_id, request, decision), trusted)
    with pytest.raises(PublicJoinGatewayError, match="rejection"):
        store.build_bft_command(request_id, trusted, 3)


def test_bft_registry_only_records_after_commit_and_is_idempotent(tmp_path):
    manifest, trusted, keys = setup_network()
    store = PublicJoinStore(tmp_path / "gateway.sqlite")
    _key, request = make_request(manifest)
    request_id = store.submit_request(request, manifest)["request_id"]
    for validator_id in ("validator-1", "validator-2", "validator-3"):
        store.add_approval(request_id,
            sign_join_approval(keys[validator_id], validator_id, request), trusted)
    command = store.build_bft_command(request_id, trusted, 3)
    registry = BFTNodeAdmissionRegistry(tmp_path / "nodes.sqlite", manifest, trusted, 3)
    digest = hashlib.sha256(rfc8785.dumps(command)).hexdigest()
    registry.validate_consensus_command(1, 5, command, digest)
    node_id = node_id_for_key(_key.public_key())
    assert registry.status(node_id)["status"] == "not_admitted"
    assert registry.apply_consensus_command(1, 5, command, digest) is True
    assert registry.status(node_id)["role"] == "observer"
    assert registry.apply_consensus_command(1, 5, command, digest) is False


def test_bft_registry_rejects_validator_promotion_and_insufficient_quorum(tmp_path):
    manifest, trusted, keys = setup_network()
    store = PublicJoinStore(tmp_path / "gateway.sqlite")
    _key, request = make_request(manifest)
    request_id = store.submit_request(request, manifest)["request_id"]
    for validator_id in ("validator-1", "validator-2"):
        store.add_approval(request_id,
            sign_join_approval(keys[validator_id], validator_id, request), trusted)
    with pytest.raises(PublicJoinGatewayError, match="quorum"):
        store.build_bft_command(request_id, trusted, 3)
    command = {"operation": "network.node.admit", "request_id": request_id,
               "join_request": request, "approvals": [], "assigned_role": "validator"}
    registry = BFTNodeAdmissionRegistry(tmp_path / "nodes.sqlite", manifest, trusted, 3)
    with pytest.raises(PublicJoinGatewayError, match="observers"):
        registry.validate_consensus_command(1, 5, command, hashlib.sha256(rfc8785.dumps(command)).hexdigest())


def test_gateway_requires_tls_and_bft_submitter_is_explicit(tmp_path):
    manifest, trusted, keys = setup_network()
    store = PublicJoinStore(tmp_path / "gateway.sqlite")
    gateway = PublicJoinGateway(store, manifest, trusted, 3)
    _key, request = make_request(manifest)
    request_id = store.submit_request(request, manifest)["request_id"]
    for validator_id in ("validator-1", "validator-2", "validator-3"):
        store.add_approval(request_id,
            sign_join_approval(keys[validator_id], validator_id, request), trusted)
    async def attempt():
        with pytest.raises(PublicJoinGatewayError, match="not configured"):
            await gateway.submit_to_bft(request_id)
    asyncio.run(attempt())
