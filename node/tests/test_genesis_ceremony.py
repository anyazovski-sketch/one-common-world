import base64
import hashlib

import pytest
import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.genesis_ceremony import (
    GenesisCeremonyError, build_genesis_proposal, finalize_genesis_ceremony,
    sign_genesis_proposal, verify_genesis_ceremony_certificate,
    build_network_genesis_command, network_genesis_command_digest,
)


def _setup():
    keys = {f"v{i}": Ed25519PrivateKey.generate() for i in range(4)}
    validators = {
        key: base64.urlsafe_b64encode(value.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )).rstrip(b"=").decode("ascii")
        for key, value in keys.items()
    }
    entries = [
        {"validator_id": key, "public_key": value}
        for key, value in sorted(validators.items())
    ]
    genesis = {
        "network_id": "one-common-world",
        "genesis_epoch": 0,
        "validator_fault_tolerance": 1,
        "validator_set_hash": hashlib.sha256(rfc8785.dumps({
            "epoch": 0,
            "fault_tolerance": 1,
            "validators": entries,
        })).hexdigest(),
        "ruleset_hash": "b" * 64,
        "original_creator_one_id": "oneid-original-creator",
    }
    return keys, genesis, build_genesis_proposal(genesis, validators)


def test_four_initial_validators_unanimously_approve_genesis():
    keys, _, proposal = _setup()
    approvals = [sign_genesis_proposal(proposal, key, private) for key, private in keys.items()]
    certificate = finalize_genesis_ceremony(proposal, approvals)
    result = verify_genesis_ceremony_certificate(certificate, proposal["proposal_digest"])
    assert result["unanimous"] is True
    assert result["validator_count"] == result["approval_count"] == 4


def test_ceremony_rejects_missing_validator_approval():
    keys, _, proposal = _setup()
    approvals = [sign_genesis_proposal(proposal, key, private)
                 for key, private in list(keys.items())[:-1]]
    with pytest.raises(GenesisCeremonyError, match="unanimous approval required"):
        finalize_genesis_ceremony(proposal, approvals)


def test_ceremony_rejects_tampered_genesis():
    keys, _, proposal = _setup()
    approvals = [sign_genesis_proposal(proposal, key, private) for key, private in keys.items()]
    certificate = finalize_genesis_ceremony(proposal, approvals)
    certificate["genesis"]["original_creator_one_id"] = "attacker"
    with pytest.raises(GenesisCeremonyError):
        verify_genesis_ceremony_certificate(certificate)


def test_ceremony_rejects_changed_approval():
    keys, _, proposal = _setup()
    approvals = [sign_genesis_proposal(proposal, key, private) for key, private in keys.items()]
    approvals[0]["signature"] = "A" * 86
    with pytest.raises(GenesisCeremonyError):
        finalize_genesis_ceremony(proposal, approvals)


def test_ceremony_rejects_duplicate_or_extra_approval():
    keys, _, proposal = _setup()
    approvals = [sign_genesis_proposal(proposal, key, private) for key, private in keys.items()]
    approvals.append(dict(approvals[0]))
    with pytest.raises(GenesisCeremonyError):
        finalize_genesis_ceremony(proposal, approvals)


def test_ceremony_digest_must_match_local_operator_pin():
    keys, _, proposal = _setup()
    approvals = [sign_genesis_proposal(proposal, key, private) for key, private in keys.items()]
    certificate = finalize_genesis_ceremony(proposal, approvals)
    with pytest.raises(GenesisCeremonyError, match="operator-pinned"):
        verify_genesis_ceremony_certificate(certificate, "0" * 64)


def test_ceremony_produces_deterministic_bft_genesis_anchor():
    keys, _, proposal = _setup()
    approvals = [sign_genesis_proposal(proposal, key, private) for key, private in keys.items()]
    certificate = finalize_genesis_ceremony(proposal, approvals)
    command = build_network_genesis_command(certificate)
    assert command == {
        "operation": "network.genesis",
        "network_id": "one-common-world",
        "genesis_hash": "sha256:" + certificate["genesis_hash"],
        "original_creator_one_id": "oneid-original-creator",
        "ceremony_certificate": certificate,
    }
    assert network_genesis_command_digest(certificate).startswith("sha256:")
