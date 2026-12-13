import base64
import json

import pytest
from cryptography.hazmat.primitives import serialization

from ocw_node.crypto import generate_keypair
from ocw_node.identity_provisioning import provision_human_one_id
from ocw_node.genesis_preparation import (
    GenesisPreparationError, prepare_genesis_proposal, write_proposal,
)


def _identity(tmp_path):
    values = {}
    for label in ["controller", "guardian-1", "guardian-2", "guardian-3"]:
        values[label] = "test-passphrase-" + label + "-long"
        values[label + " confirmation"] = values[label]
    result = provision_human_one_id(tmp_path / "identity", "Founder", lambda label: values[label])
    return tmp_path / "identity" / "one-id.json"


def _validators(tmp_path, count=4):
    entries = []
    for index in range(count):
        _, public = generate_keypair()
        raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        entries.append({
            "validator_id": f"validator-{index + 1}",
            "public_key": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
        })
    path = tmp_path / "validators.json"
    path.write_text(json.dumps({"validators": entries}))
    return path


def test_prepares_genesis_from_real_human_identity_and_validator_public_keys(tmp_path):
    identity = _identity(tmp_path)
    validators = _validators(tmp_path)
    proposal = prepare_genesis_proposal(
        identity, validators, "one-common-world-mainnet", "a" * 64, 1
    )
    assert proposal["genesis"]["original_creator_one_id"].startswith("one:")
    assert proposal["genesis"]["genesis_epoch"] == 0
    assert len(proposal["initial_validators"]) == 4
    assert proposal["preparation_status"] == "unsigned_proposal"
    assert proposal["proposal_digest"]


def test_rejects_tampered_creator_identity(tmp_path):
    identity = _identity(tmp_path)
    data = json.loads(identity.read_text())
    data["display_name"] = "forged"
    identity.write_text(json.dumps(data))
    with pytest.raises(GenesisPreparationError, match="signature is invalid"):
        prepare_genesis_proposal(identity, _validators(tmp_path), "one-mainnet", "a" * 64, 1)


def test_rejects_insufficient_validator_count(tmp_path):
    with pytest.raises(GenesisPreparationError, match="at least 3f+1"):
        prepare_genesis_proposal(_identity(tmp_path), _validators(tmp_path, 3), "one-mainnet", "a" * 64, 1)


def test_proposal_writer_refuses_overwrite(tmp_path):
    output = tmp_path / "output"
    proposal = prepare_genesis_proposal(_identity(tmp_path), _validators(tmp_path), "one-mainnet", "a" * 64, 1)
    write_proposal(output, proposal)
    with pytest.raises(GenesisPreparationError, match="refusing to overwrite"):
        write_proposal(output, proposal)
