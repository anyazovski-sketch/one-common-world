import base64
import os
import stat

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.p2p import node_id_for_key
from ocw_node.public_runtime import PublicRuntimeError, validate_public_config


def _b64(key):
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _config(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    local = Ed25519PrivateKey.generate()
    peers = []
    for index in range(3):
        key = Ed25519PrivateKey.generate()
        peers.append({
            "operator_id": f"operator-{index}",
            "validator_id": f"validator-{index}",
            "host": f"node-{index}.example.net",
            "port": 19000 + index,
            "public_key": _b64(key),
        })
    key_file = tmp_path / "validator.pem"
    key_file.write_bytes(local.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    os.chmod(key_file, 0o600)
    paths = {}
    for name in ("tls.crt", "tls.key", "ca.crt", "trust.json", "ceremony.json"):
        path = tmp_path / name
        path.write_text("fixture")
        paths[name] = name
    os.chmod(tmp_path / "tls.key", 0o600)
    return {
        "protocol": "ocw-public-validator-runtime",
        "protocol_version": "0.1.0",
        "operator_id": "operator-local",
        "network_id": "ocw-mainnet",
        "validator_id": "validator-local",
        "node_id": node_id_for_key(local.public_key()),
        "validator_public_key": _b64(local),
        "listen_host": "node-local.example.net",
        "listen_port": 19010,
        "private_key_file": "validator.pem",
        "tls_certificate_file": paths["tls.crt"],
        "tls_private_key_file": paths["tls.key"],
        "tls_ca_file": paths["ca.crt"],
        "genesis_trust_file": paths["trust.json"],
        "genesis_trust_authority_public_key": _b64(Ed25519PrivateKey.generate()),
        "genesis_ceremony_file": paths["ceremony.json"],
        "expected_ceremony_digest": "a" * 64,
        "state_dir": str(tmp_path.parent / (tmp_path.name + "-persistent")),
        "peers": peers,
    }


def test_validates_public_runtime_config_and_three_pinned_peers(tmp_path):
    document = _config(tmp_path / "config")
    report = validate_public_config(document, tmp_path / "config" / "node.json")
    assert report["network_id"] == "ocw-mainnet"
    assert report["validator_id"] == "validator-local"
    assert len(report["peers"]) == 3
    assert report["state_dir"].is_absolute()


def test_rejects_loopback_public_listener(tmp_path):
    document = _config(tmp_path / "config")
    document["listen_host"] = "127.0.0.1"
    with pytest.raises(PublicRuntimeError, match="public DNS|private|loopback"):
        validate_public_config(document, tmp_path / "config" / "node.json")


def test_requires_three_independently_pinned_peers(tmp_path):
    document = _config(tmp_path / "config")
    document["peers"].pop()
    with pytest.raises(PublicRuntimeError, match="at least three"):
        validate_public_config(document, tmp_path / "config" / "node.json")


def test_rejects_peer_operator_reuse(tmp_path):
    document = _config(tmp_path / "config")
    document["peers"][1]["operator_id"] = document["peers"][0]["operator_id"]
    with pytest.raises(PublicRuntimeError, match="must be unique"):
        validate_public_config(document, tmp_path / "config" / "node.json")


def test_rejects_private_key_permissions_broader_than_owner(tmp_path):
    document = _config(tmp_path / "config")
    os.chmod(tmp_path / "config" / "validator.pem", 0o644)
    with pytest.raises(PublicRuntimeError, match="owner-only"):
        validate_public_config(document, tmp_path / "config" / "node.json")


def test_requires_persistent_state_outside_source_config_tree(tmp_path):
    document = _config(tmp_path / "config")
    document["state_dir"] = str(tmp_path / "config" / "data")
    with pytest.raises(PublicRuntimeError, match="outside the source tree"):
        validate_public_config(document, tmp_path / "config" / "node.json")



def test_rejects_node_id_not_derived_from_pinned_validator_key(tmp_path):
    document = _config(tmp_path / "config")
    document["node_id"] = "ocw-node:forged"
    with pytest.raises(PublicRuntimeError, match="does not match"):
        validate_public_config(document, tmp_path / "config" / "node.json")


@pytest.mark.parametrize("host", ["10.0.0.8", "192.168.1.10", "169.254.1.2", "::1", "localhost"])
def test_rejects_non_public_peer_endpoints(tmp_path, host):
    document = _config(tmp_path / "config")
    document["peers"][0]["host"] = host
    with pytest.raises(PublicRuntimeError, match="public DNS|private|loopback|reserved"):
        validate_public_config(document, tmp_path / "config" / "node.json")


def test_rejects_malformed_dns_peer_endpoint(tmp_path):
    document = _config(tmp_path / "config")
    document["peers"][0]["host"] = "not a valid host"
    with pytest.raises(PublicRuntimeError, match="public DNS"):
        validate_public_config(document, tmp_path / "config" / "node.json")
