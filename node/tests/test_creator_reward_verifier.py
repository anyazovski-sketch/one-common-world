from collections import deque
import copy
import hashlib
import rfc8785
import base64
from cryptography.hazmat.primitives import serialization
import json
import sqlite3

import pytest

from ocw_node.bft import BFTStateMachine
from ocw_node.commit_sync import CommitCertificateStore
from ocw_node.consensus import ValidatorSet
from ocw_node.creator_reward_verifier import (
    CreatorRewardVerificationError, MainnetCreatorRewardVerifier, certificate_digest,
)
from ocw_node.crypto import generate_keypair
from ocw_node.genesis_ceremony import build_genesis_proposal, sign_genesis_proposal, finalize_genesis_ceremony, build_network_genesis_command
from ocw_node.epoch_transition import (
    EpochTransitionStore, approve_transition, build_transition, transition_hash, validator_set_hash,
)


def _keys(prefix):
    return {f"{prefix}{i}": generate_keypair()[0] for i in range(4)}


def _commit(tmp_path, engines, height, command):
    proposer = sorted(engines)[0]
    queue = deque((proposer, message) for message in engines[proposer].propose(height, command))
    while queue:
        sender, message = queue.popleft()
        for recipient, engine in engines.items():
            if recipient != sender:
                queue.extend((recipient, outgoing) for outgoing in engine.receive(message))
    return engines[proposer]


def _scenario(tmp_path):
    old_keys, new_keys = _keys("old"), _keys("new")
    old_set = ValidatorSet(0, {name: key.public_key() for name, key in old_keys.items()}, 1)
    new_set = ValidatorSet(1, {name: key.public_key() for name, key in new_keys.items()}, 1)
    old_engines = {
        name: BFTStateMachine(name, key, old_set, tmp_path / f"old-{name}.sqlite")
        for name, key in old_keys.items()
    }
    network_id = "one-common-world"
    creator_one_id = "oneid-original-creator"
    initial_validators = {
        name: base64.urlsafe_b64encode(
            key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).rstrip(b"=").decode("ascii")
        for name, key in old_keys.items()
    }
    genesis = {
        "network_id": network_id,
        "genesis_epoch": 0,
        "validator_fault_tolerance": old_set.fault_tolerance,
        "validator_set_hash": validator_set_hash(old_set),
        "ruleset_hash": hashlib.sha256(b"test-ruleset").hexdigest(),
        "original_creator_one_id": creator_one_id,
    }
    proposal = build_genesis_proposal(genesis, initial_validators)
    approvals = [
        sign_genesis_proposal(proposal, name, key) for name, key in old_keys.items()
    ]
    ceremony = finalize_genesis_ceremony(proposal, approvals)
    genesis_hash = "sha256:" + proposal["genesis_hash"]
    genesis_command = build_network_genesis_command(ceremony)
    old_engine = _commit(tmp_path, old_engines, 0, genesis_command)
    archive = CommitCertificateStore(tmp_path / "certificates.sqlite", old_engine)
    genesis_certificate = archive.build_local(0)
    archive.store(genesis_certificate)

    transition = build_transition(
        old_set, {name: key.public_key() for name, key in new_keys.items()},
        1, activation_height=3)
    transition_certificate = approve_transition(transition, old_keys, new_keys)
    _commit(tmp_path, old_engines, 1,
            {"operation": "network.genesis.checkpoint", "network_id": network_id})
    anchor_engine = _commit(
        tmp_path, old_engines, 2,
        {"operation": "validator.epoch_transition",
         "transition_hash": transition_hash(transition)})
    anchor = CommitCertificateStore(tmp_path / "anchor-certificates.sqlite", anchor_engine).build_local(2)

    epoch_store = EpochTransitionStore(tmp_path / "epochs.sqlite", old_set)
    epoch_store.add(transition_certificate)
    epoch_store.record_commit_anchor(1, anchor, old_set)

    new_engines = {
        name: BFTStateMachine(name, key, new_set, tmp_path / f"new-{name}.sqlite")
        for name, key in new_keys.items()
    }
    activation_command = {
        "operation": "network.mainnet.activated",
        "network_id": network_id,
        "genesis_hash": genesis_hash,
        "original_creator_one_id": creator_one_id,
    }
    new_engine = _commit(tmp_path, new_engines, 0, activation_command)
    activation_certificate = CommitCertificateStore(
        tmp_path / "activation-certificates.sqlite", new_engine).build_local(0)
    archive.store_historical(activation_certificate, new_set)

    manifest = {
        "network_id": network_id,
        "genesis_hash": genesis_hash,
        "original_creator_one_id": creator_one_id,
        "genesis_command_digest": certificate_digest(genesis_certificate),
    }
    verifier = MainnetCreatorRewardVerifier(archive, epoch_store, manifest)
    payload = {
        "reward_type": "ORIGINAL_CREATOR_MAINNET",
        "source_id": "one-common-world:mainnet-creator-reward:v1",
        "beneficiary_role": "ORIGINAL_CREATOR",
        "amount_atomic": "10000000000000",
        "registered_coauthor_one_ids": [],
        "beneficiary_one_id": creator_one_id,
        "eligibility_proof_digest": certificate_digest(activation_certificate),
    }
    return verifier, payload, archive, activation_certificate, new_set, new_engines


def test_creator_verifier_accepts_activation_after_historical_validator_rotation(tmp_path):
    verifier, payload, _, _, _, _ = _scenario(tmp_path)
    assert verifier.verify_payload(payload) is True
    assert verifier.activation_certificate_digest() == payload["eligibility_proof_digest"]


def test_creator_verifier_rejects_another_beneficiary(tmp_path):
    verifier, payload, _, _, _, _ = _scenario(tmp_path)
    payload["beneficiary_one_id"] = "oneid-impostor"
    assert verifier.verify_payload(payload) is False


def test_creator_verifier_rejects_activation_from_another_genesis(tmp_path):
    verifier, payload, archive, activation, members, new_engines = _scenario(tmp_path)
    wrong_command = dict(activation["value"])
    wrong_command["genesis_hash"] = "sha256:" + "f" * 64
    _commit(tmp_path, new_engines, 1, wrong_command)
    wrong_engine = new_engines[sorted(new_engines)[0]]
    wrong_certificate = CommitCertificateStore(
        tmp_path / "wrong-activation-certificates.sqlite", wrong_engine).build_local(1)
    archive.store_historical(wrong_certificate, members)
    assert verifier.verify_payload({
        **payload, "eligibility_proof_digest": certificate_digest(wrong_certificate)
    }) is False


def test_creator_verifier_rejects_tampered_archived_bft_certificate(tmp_path):
    verifier, payload, archive, activation, _, _ = _scenario(tmp_path)
    changed = copy.deepcopy(activation)
    changed["commit_qc"][0]["signature"] = "invalid"
    with sqlite3.connect(archive.database) as db:
        db.execute(
            "INSERT INTO commit_certificates(epoch,height,value_hash,certificate_json) VALUES(?,?,?,?)",
            (changed["epoch"], 1, changed["value_hash"], json.dumps(changed)),
        )
    assert verifier.verify_payload({
        **payload, "eligibility_proof_digest": certificate_digest(changed)
    }) is False


def test_creator_verifier_rejects_pinned_genesis_manifest_mismatch(tmp_path):
    verifier, payload, _, _, _, _ = _scenario(tmp_path)
    verifier.trusted_genesis["original_creator_one_id"] = "oneid-replaced"
    assert verifier.verify_payload(payload) is False


def test_creator_verifier_rejects_duplicate_mainnet_activation_events(tmp_path):
    verifier, payload, archive, activation, members, new_engines = _scenario(tmp_path)
    _commit(tmp_path, new_engines, 1, dict(activation["value"]))
    duplicate_engine = new_engines[sorted(new_engines)[0]]
    duplicate = CommitCertificateStore(
        tmp_path / "duplicate-activation-certificates.sqlite", duplicate_engine).build_local(1)
    archive.store_historical(duplicate, members)
    with pytest.raises(CreatorRewardVerificationError, match="exactly one"):
        verifier.activation_certificate_digest()


def test_creator_verifier_validates_genesis_and_pre_activation_bft_gate(tmp_path):
    verifier, _, archive, activation, _, _ = _scenario(tmp_path)
    genesis_command = build_network_genesis_command(
        verifier._verify_genesis()["value"]["ceremony_certificate"]
    )
    assert verifier.validate_genesis_command(genesis_command, 0, 0) is True
    assert verifier.validate_genesis_command(genesis_command, 0, 1) is False
    with sqlite3.connect(archive.database) as db:
        db.execute("DELETE FROM commit_certificates WHERE epoch=? AND height=?",
                   (activation["epoch"], activation["height"]))
    assert verifier.validate_activation_command(activation["value"]) is True
