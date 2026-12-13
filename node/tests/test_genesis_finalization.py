import base64
import hashlib

import pytest
import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.bft import value_digest
from ocw_node.consensus import ValidatorSet
from ocw_node.genesis_ceremony import (
    build_genesis_proposal, build_network_genesis_command,
    finalize_genesis_ceremony, sign_genesis_proposal,
)
from ocw_node.genesis_finalization import GenesisFinalizationError, GenesisFinalizationStore


def _fixture(tmp_path):
    keys = {f"v{i}": Ed25519PrivateKey.generate() for i in range(4)}
    validators = {
        name: base64.urlsafe_b64encode(
            key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).rstrip(b"=").decode("ascii")
        for name, key in keys.items()
    }
    members = ValidatorSet(epoch=0, validators={
        name: key.public_key() for name, key in keys.items()
    }, fault_tolerance=1)
    entries = [{"validator_id": name, "public_key": key} for name, key in sorted(validators.items())]
    genesis = {
        "network_id": "ocw-genesis-test",
        "genesis_epoch": 0,
        "validator_fault_tolerance": 1,
        "validator_set_hash": hashlib.sha256(rfc8785.dumps({
            "epoch": 0, "fault_tolerance": 1, "validators": entries,
        })).hexdigest(),
        "ruleset_hash": hashlib.sha256(b"test-ruleset").hexdigest(),
        "original_creator_one_id": "oneid-test-creator",
    }
    proposal = build_genesis_proposal(genesis, validators)
    approvals = [sign_genesis_proposal(proposal, name, key) for name, key in keys.items()]
    certificate = finalize_genesis_ceremony(proposal, approvals)
    command = build_network_genesis_command(certificate)
    store = GenesisFinalizationStore(tmp_path / "genesis.sqlite3", proposal["proposal_digest"])
    return keys, members, proposal, certificate, command, store


def test_genesis_bft_finalization_is_immutable_and_survives_store_reopen(tmp_path):
    _, members, proposal, certificate, command, store = _fixture(tmp_path)
    digest = value_digest(command)
    assert store.validate_command(command, 0, 0, members)["command_digest"] == digest
    assert store.apply_finalized(0, 0, command, digest, members) is True
    assert store.apply_finalized(0, 0, command, digest, members) is False

    reopened = GenesisFinalizationStore(
        tmp_path / "genesis.sqlite3", proposal["proposal_digest"]
    )
    restored = reopened.get_finalized()
    assert restored is not None
    assert restored["epoch"] == 0 and restored["height"] == 0
    assert restored["command_digest"] == digest
    assert restored["command"]["ceremony_certificate"] == certificate


def test_genesis_finalization_rejects_wrong_operator_pinned_digest(tmp_path):
    _, members, _, _, command, _ = _fixture(tmp_path)
    store = GenesisFinalizationStore(tmp_path / "wrong.sqlite3", "0" * 64)
    with pytest.raises(GenesisFinalizationError, match="pinned"):
        store.validate_command(command, 0, 0, members)


def test_genesis_finalization_rejects_a_different_validator_set(tmp_path):
    _, _, _, _, command, _ = _fixture(tmp_path)
    other_keys = {f"other{i}": Ed25519PrivateKey.generate() for i in range(4)}
    other_members = ValidatorSet(
        epoch=0, validators={name: key.public_key() for name, key in other_keys.items()},
        fault_tolerance=1,
    )
    store = GenesisFinalizationStore(
        tmp_path / "different-set.sqlite3",
        command["ceremony_certificate"]["proposal_digest"],
    )
    with pytest.raises(GenesisFinalizationError, match="validator keys"):
        store.validate_command(command, 0, 0, other_members)


def test_genesis_finalization_only_accepts_epoch_zero_height_zero(tmp_path):
    _, members, proposal, _, command, _ = _fixture(tmp_path)
    store = GenesisFinalizationStore(tmp_path / "wrong-slot.sqlite3", proposal["proposal_digest"])
    with pytest.raises(GenesisFinalizationError, match="height zero"):
        store.validate_command(command, 0, 1, members)
