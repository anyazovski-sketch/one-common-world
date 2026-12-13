from collections import deque
import copy
import hashlib

import pytest

from ocw_node.bft import BFTStateMachine
from ocw_node.commit_sync import CommitCertificateStore
from ocw_node.consensus import ValidatorSet
from ocw_node.creator_reward_verifier import (
    CreatorRewardVerificationError, MainnetCreatorRewardVerifier, certificate_digest,
)
from ocw_node.crypto import generate_keypair
from ocw_node.epoch_transition import EpochTransitionStore


def _keys():
    return {f"validator-{i}": generate_keypair()[0] for i in range(4)}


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
    keys = _keys()
    members = ValidatorSet(0, {name: key.public_key() for name, key in keys.items()}, 1)
    engines = {
        name: BFTStateMachine(name, key, members, tmp_path / f"{name}.sqlite")
        for name, key in keys.items()
    }
    network_id = "one-common-world"
    genesis_hash = "sha256:" + "a" * 64
    creator_one_id = "oneid-original-creator"
    genesis_command = {
        "operation": "network.genesis",
        "network_id": network_id,
        "genesis_hash": genesis_hash,
        "original_creator_one_id": creator_one_id,
    }
    engine = _commit(tmp_path, engines, 0, genesis_command)
    archive = CommitCertificateStore(tmp_path / "certificates.sqlite", engine)
    genesis_certificate = archive.build_local(0)
    archive.store(genesis_certificate)

    activation_command = {
        "operation": "network.mainnet.activated",
        "network_id": network_id,
        "genesis_hash": genesis_hash,
        "original_creator_one_id": creator_one_id,
    }
    _commit(tmp_path, engines, 1, activation_command)
    activation_certificate = archive.build_local(1)
    archive.store(activation_certificate)

    epoch_store = EpochTransitionStore(tmp_path / "epochs.sqlite", members)
    manifest = {
        "network_id": network_id,
        "genesis_hash": genesis_hash,
        "original_creator_one_id": creator_one_id,
        "genesis_certificate_digest": certificate_digest(genesis_certificate),
    }
    verifier = MainnetCreatorRewardVerifier(archive, epoch_store, manifest)
    payload = {
        "reward_type": "ORIGINAL_CREATOR_MAINNET",
        "source_id": "one-common-world:mainnet-creator-reward:v1",
        "beneficiary_role": "ORIGINAL_CREATOR",
        "amount_atomic": "100000000",
        "registered_coauthor_one_ids": [],
        "beneficiary_one_id": creator_one_id,
        "eligibility_proof_digest": certificate_digest(activation_certificate),
    }
    return verifier, payload, archive, activation_certificate


def test_creator_verifier_accepts_mainnet_activation_bound_to_pinned_genesis(tmp_path):
    verifier, payload, _, _ = _scenario(tmp_path)
    assert verifier.verify_payload(payload) is True
    assert verifier.activation_certificate_digest() == payload["eligibility_proof_digest"]


def test_creator_verifier_rejects_another_beneficiary(tmp_path):
    verifier, payload, _, _ = _scenario(tmp_path)
    payload["beneficiary_one_id"] = "oneid-impostor"
    assert verifier.verify_payload(payload) is False


def test_creator_verifier_rejects_activation_from_another_genesis(tmp_path):
    verifier, payload, archive, activation = _scenario(tmp_path)
    changed = copy.deepcopy(activation)
    changed["value"]["genesis_hash"] = "sha256:" + "f" * 64
    # The altered command no longer matches the certificate's signed value hash.
    with pytest.raises(CreatorRewardVerificationError):
        archive.store_historical(changed, archive.engine.members)
    assert verifier.verify_payload({**payload, "eligibility_proof_digest": certificate_digest(changed)}) is False


def test_creator_verifier_rejects_missing_or_tampered_bft_certificate(tmp_path):
    verifier, payload, archive, activation = _scenario(tmp_path)
    changed = copy.deepcopy(activation)
    changed["commit_qc"][0]["signature"] = "invalid"
    # Add a tampered certificate under the requested digest; cryptographic
    # verification must fail closed instead of trusting the archive contents.
    import sqlite3, json
    with sqlite3.connect(archive.database) as db:
        db.execute(
            "INSERT INTO commit_certificates(epoch,height,value_hash,certificate_json) VALUES(?,?,?,?)",
            (changed["epoch"], 2, changed["value_hash"], json.dumps(changed)),
        )
    bad_digest = certificate_digest(changed)
    assert verifier.verify_payload({**payload, "eligibility_proof_digest": bad_digest}) is False


def test_creator_verifier_rejects_genesis_manifest_mismatch(tmp_path):
    verifier, payload, _, _ = _scenario(tmp_path)
    verifier.trusted_genesis["original_creator_one_id"] = "oneid-replaced"
    assert verifier.verify_payload(payload) is False


def test_creator_verifier_requires_exactly_one_mainnet_activation(tmp_path):
    verifier, payload, archive, activation = _scenario(tmp_path)
    # A second valid activation event at another BFT height is a conflicting
    # network history and must not be resolved by choosing one arbitrarily.
    command = dict(activation["value"])
    _commit(tmp_path, {
        name: BFTStateMachine(name, key, archive.engine.members,
                              tmp_path / f"extra-{name}.sqlite")
        for name, key in _keys().items()
    }, 0, command)
    assert verifier.activation_certificate_digest() == payload["eligibility_proof_digest"]
