import json
import stat

import pytest

from ocw_node.crypto import generate_keypair
from ocw_node.genesis_ceremony import build_genesis_proposal, sign_genesis_proposal
from ocw_node.genesis_operator import (
    GenesisOperatorError, assemble_certificate, create_validator_key_vault,
    sign_proposal_file, verify_certificate_file,
)
from ocw_node.genesis_preparation import prepare_genesis_proposal
from ocw_node.identity_provisioning import provision_human_one_id


def _identity(tmp_path):
    values = {}
    for label in ["controller", "guardian-1", "guardian-2", "guardian-3"]:
        values[label] = "test-passphrase-" + label + "-long"
        values[label + " confirmation"] = values[label]
    provision_human_one_id(tmp_path / "identity", "Founder", lambda label: values[label])
    return tmp_path / "identity" / "one-id.json"


def _four_operator_inputs(tmp_path):
    identity = _identity(tmp_path)
    entries, keys = [], {}
    for index in range(4):
        private, public = generate_keypair()
        from cryptography.hazmat.primitives import serialization
        import base64
        raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        validator_id = f"validator-{index + 1}"
        keys[validator_id] = private
        entries.append({
            "validator_id": validator_id,
            "public_key": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
        })
    validators_path = tmp_path / "validators.json"
    validators_path.write_text(json.dumps({"validators": entries}))
    proposal = prepare_genesis_proposal(
        identity, validators_path, "one-common-world-mainnet", "d" * 64, 1
    )
    proposal_path = tmp_path / "genesis-proposal.json"
    proposal_path.write_text(json.dumps(proposal))
    return proposal_path, keys


def test_each_operator_key_vault_is_encrypted_and_private(tmp_path):
    result = create_validator_key_vault(tmp_path / "v1", "validator-1", "a-very-long-test-passphrase")
    private = tmp_path / "v1" / "validator.pk8.pem.enc"
    public = tmp_path / "v1" / "validator-public.json"
    assert private.exists() and public.exists()
    assert stat.S_IMODE(private.stat().st_mode) == 0o600
    assert json.loads(public.read_text())["validator_id"] == result["validator_id"]


def test_four_independent_approvals_assemble_and_verify(tmp_path):
    proposal_path, keys = _four_operator_inputs(tmp_path)
    approvals = []
    for validator_id, private_key in keys.items():
        key_path = tmp_path / f"{validator_id}.key"
        from ocw_node.one_id import encrypt_private_key
        key_path.write_bytes(encrypt_private_key(private_key, b"strong-test-passphrase"))
        output = tmp_path / f"{validator_id}.approval.json"
        sign_proposal_file(proposal_path, key_path, validator_id, "strong-test-passphrase", output)
        approvals.append(output)
    certificate_path = tmp_path / "certificate.json"
    result = assemble_certificate(proposal_path, approvals, certificate_path)
    verified = verify_certificate_file(certificate_path)
    assert result["approval_count"] == 4
    assert verified["unanimous"] is True
    assert verified["validator_count"] == 4


def test_signing_rejects_wrong_private_key(tmp_path):
    proposal_path, _ = _four_operator_inputs(tmp_path)
    wrong, _ = generate_keypair()
    from ocw_node.one_id import encrypt_private_key
    key_path = tmp_path / "wrong.key"
    key_path.write_bytes(encrypt_private_key(wrong, b"strong-test-passphrase"))
    with pytest.raises(GenesisOperatorError, match="could not sign proposal"):
        sign_proposal_file(proposal_path, key_path, "validator-1", "strong-test-passphrase", tmp_path / "approval.json")


def test_certificate_verification_honors_operator_digest_pin(tmp_path):
    proposal_path, keys = _four_operator_inputs(tmp_path)
    approvals = []
    for validator_id, private_key in keys.items():
        from ocw_node.genesis_ceremony import sign_genesis_proposal
        proposal = json.loads(proposal_path.read_text())
        approval = sign_genesis_proposal(proposal, validator_id, private_key)
        path = tmp_path / f"{validator_id}.approval.json"
        path.write_text(json.dumps({
            "protocol": "ocw-genesis-approval", "protocol_version": "1",
            "proposal_digest": proposal["proposal_digest"], **approval,
        }))
        approvals.append(path)
    cert = tmp_path / "cert.json"
    assemble_certificate(proposal_path, approvals, cert)
    with pytest.raises(GenesisOperatorError, match="operator-pinned"):
        verify_certificate_file(cert, "0" * 64)


def test_assembly_rejects_duplicate_or_missing_validator_approval(tmp_path):
    proposal_path, keys = _four_operator_inputs(tmp_path)
    proposal = json.loads(proposal_path.read_text())
    approvals = []
    for validator_id, private_key in list(keys.items())[:3]:
        approval = sign_genesis_proposal(proposal, validator_id, private_key)
        path = tmp_path / f"{validator_id}.approval.json"
        path.write_text(json.dumps({
            "protocol": "ocw-genesis-approval", "protocol_version": "1",
            "proposal_digest": proposal["proposal_digest"], **approval,
        }))
        approvals.append(path)
    with pytest.raises(GenesisOperatorError, match="unanimous approval required"):
        assemble_certificate(proposal_path, approvals, tmp_path / "missing-cert.json")
