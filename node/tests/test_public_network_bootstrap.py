import hashlib

import pytest
import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.genesis_ceremony import build_genesis_proposal, sign_genesis_proposal, finalize_genesis_ceremony
from ocw_node.public_network_bootstrap import (
    NetworkBootstrapError, build_bootstrap_manifest, verify_bootstrap_manifest,
    create_node_join_request, verify_node_join_request,
)
from ocw_node.p2p import node_id_for_key


def ceremony_fixture():
    validators = {}
    private = {}
    for index in range(4):
        key = Ed25519PrivateKey.generate()
        validator_id = f"validator-{index + 1}"
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        import base64
        validators[validator_id] = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        private[validator_id] = key
    validator_entries = [{"validator_id": key, "public_key": value}
                         for key, value in sorted(validators.items())]
    genesis = {
        "network_id": "one-common-world-mainnet",
        "genesis_epoch": 0,
        "validator_fault_tolerance": 1,
        "validator_set_hash": hashlib.sha256(rfc8785.dumps({
            "epoch": 0, "fault_tolerance": 1,
            "validators": [{"validator_id": k, "public_key": v}
                           for k, v in sorted(validators.items())],
        })).hexdigest(),
        "ruleset_hash": "a" * 64,
        "original_creator_one_id": "one:human:founder",
    }
    proposal = build_genesis_proposal(genesis, validators)
    approvals = [sign_genesis_proposal(proposal, key, private[key]) for key in validators]
    return finalize_genesis_ceremony(proposal, approvals), private


def seeds_for(certificate):
    return [{"validator_id": validator_id, "host": f"seed-{index}.example", "port": 19000 + index}
            for index, validator_id in enumerate(sorted(certificate["initial_validators"]))]


def test_bootstrap_manifest_is_anchored_to_unanimous_genesis():
    certificate, _ = ceremony_fixture()
    manifest = build_bootstrap_manifest(certificate, seeds_for(certificate))
    result = verify_bootstrap_manifest(manifest, certificate, certificate["proposal_digest"])
    assert result["status"] == "valid"
    assert result["validator_count"] == 4
    assert result["runtime_started"] is False


def test_bootstrap_rejects_modified_genesis_seed_key_or_missing_validator():
    certificate, _ = ceremony_fixture()
    manifest = build_bootstrap_manifest(certificate, seeds_for(certificate))
    changed = dict(manifest)
    changed["genesis_hash"] = "0" * 64
    with pytest.raises(NetworkBootstrapError, match="does not match pinned Genesis"):
        verify_bootstrap_manifest(changed, certificate, certificate["proposal_digest"])
    changed = dict(manifest)
    changed["seeds"] = manifest["seeds"][:-1]
    with pytest.raises(NetworkBootstrapError, match="every initial validator"):
        verify_bootstrap_manifest(changed, certificate, certificate["proposal_digest"])
    changed = dict(manifest)
    changed["seeds"] = [dict(x) for x in manifest["seeds"]]
    changed["seeds"][0]["public_key"] = manifest["seeds"][1]["public_key"]
    with pytest.raises(NetworkBootstrapError):
        verify_bootstrap_manifest(changed, certificate, certificate["proposal_digest"])


def test_bootstrap_requires_all_initial_validator_seed_endpoints():
    certificate, _ = ceremony_fixture()
    with pytest.raises(NetworkBootstrapError, match="one seed endpoint"):
        build_bootstrap_manifest(certificate, seeds_for(certificate)[:3])


def test_signed_join_request_proves_key_control_but_does_not_admit_node():
    certificate, _ = ceremony_fixture()
    manifest = build_bootstrap_manifest(certificate, seeds_for(certificate))
    new_key = Ed25519PrivateKey.generate()
    request = create_node_join_request(new_key, manifest, "new-node.example", 20000, issued_at=1000)
    result = verify_node_join_request(request, manifest, now=1050)
    assert result["status"] == "signature_valid"
    assert result["node_id"] == node_id_for_key(new_key.public_key())
    assert result["admitted"] is False


def test_join_request_rejects_tampering_expiry_and_other_network():
    certificate, _ = ceremony_fixture()
    manifest = build_bootstrap_manifest(certificate, seeds_for(certificate))
    key = Ed25519PrivateKey.generate()
    request = create_node_join_request(key, manifest, "new-node.example", 20000, issued_at=1000)
    changed = dict(request)
    changed["host"] = "attacker.example"
    with pytest.raises(NetworkBootstrapError, match="signature"):
        verify_node_join_request(changed, manifest, now=1050)
    with pytest.raises(NetworkBootstrapError, match="expired"):
        verify_node_join_request(request, manifest, now=1400)
    other = dict(manifest)
    other["network_id"] = "other-network"
    with pytest.raises(NetworkBootstrapError, match="another network"):
        verify_node_join_request(request, other, now=1050)
