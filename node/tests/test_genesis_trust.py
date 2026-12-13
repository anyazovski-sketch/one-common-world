import base64
import copy
import hashlib

import pytest
import rfc8785
from cryptography.hazmat.primitives import serialization

from ocw_node.crypto import generate_keypair
from ocw_node.genesis_trust import (
    GENESIS_TRUST_PREFIX, GenesisTrustError, verify_genesis_trust,
)


def _signed_manifest():
    private, public = generate_keypair()
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pinned = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    genesis = {
        "network_id": "one-common-world",
        "genesis_epoch": 0,
        "validator_fault_tolerance": 1,
        "validator_set_hash": "a" * 64,
        "ruleset_hash": "b" * 64,
        "original_creator_one_id": "oneid-original-creator",
    }
    manifest = {
        "protocol": "ocw-genesis-trust",
        "protocol_version": "1",
        "genesis": genesis,
        "genesis_hash": hashlib.sha256(rfc8785.dumps(genesis)).hexdigest(),
        "trust_authority_key_id": "ocw-genesis-authority-1",
    }
    signature = private.sign(GENESIS_TRUST_PREFIX + rfc8785.dumps(manifest))
    manifest["signature"] = {
        "algorithm": "Ed25519", "encoding": "base64url-nopad",
        "value": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"),
    }
    return manifest, pinned


def test_verifies_signed_canonical_genesis_manifest():
    manifest, pinned = _signed_manifest()
    result = verify_genesis_trust(manifest, pinned)
    assert result.network_id == "one-common-world"
    assert result.genesis_epoch == 0
    assert result.original_creator_one_id == "oneid-original-creator"
    assert result.genesis_hash == "sha256:" + manifest["genesis_hash"]


def test_rejects_manifest_signed_by_unpinned_key():
    manifest, _ = _signed_manifest()
    _, wrong_public = generate_keypair()
    raw = wrong_public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    wrong_pin = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    with pytest.raises(GenesisTrustError, match="signature is not trusted"):
        verify_genesis_trust(manifest, wrong_pin)


def test_rejects_genesis_content_tampering():
    manifest, pinned = _signed_manifest()
    changed = copy.deepcopy(manifest)
    changed["genesis"]["original_creator_one_id"] = "oneid-attacker"
    with pytest.raises(GenesisTrustError, match="content hash mismatch"):
        verify_genesis_trust(changed, pinned)


def test_rejects_signature_tampering():
    manifest, pinned = _signed_manifest()
    changed = copy.deepcopy(manifest)
    changed["signature"]["value"] = "A" * 86
    with pytest.raises(GenesisTrustError, match="signature is not trusted"):
        verify_genesis_trust(changed, pinned)


def test_rejects_unknown_manifest_fields():
    manifest, pinned = _signed_manifest()
    manifest["operator_override"] = True
    with pytest.raises(GenesisTrustError, match="missing or unknown"):
        verify_genesis_trust(manifest, pinned)


def test_rejects_nonzero_genesis_epoch():
    manifest, pinned = _signed_manifest()
    changed = copy.deepcopy(manifest)
    changed["genesis"]["genesis_epoch"] = 1
    with pytest.raises(GenesisTrustError):
        verify_genesis_trust(changed, pinned)
