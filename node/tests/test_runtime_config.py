import base64
import json

import pytest
from cryptography.hazmat.primitives import serialization

from ocw_node.crypto import generate_keypair
from ocw_node.p2p import node_id_for_key
from ocw_node.runtime_config import RuntimeConfigError, validate_cluster_config


def _manifest(tmp_path):
    nodes = []
    for index in range(4):
        private, public = generate_keypair()
        raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        nodes.append({
            "node_id": node_id_for_key(public),
            "validator_id": "validator-" + str(index),
            "public_key": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
            "private_key_file": "keys/validator-" + str(index) + ".key",
            "p2p_port": 8765 + index,
            "state_dir": "validator-" + str(index),
            "bind_host": "127.0.0.1",
        })
    return {
        "protocol": "ocw-portable-cluster",
        "protocol_version": "0.1.0",
        "network_id": "ocw-local-qualification",
        "data_root": "data",
        "nodes": nodes,
    }


def test_validates_four_distinct_loopback_validators(tmp_path):
    report = validate_cluster_config(_manifest(tmp_path), tmp_path / "cluster.json")
    assert report["status"] == "valid"
    assert report["validator_count"] == 4
    assert report["runtime_started"] is False
    assert len({node["p2p_port"] for node in report["nodes"]}) == 4


def test_rejects_duplicate_ports(tmp_path):
    manifest = _manifest(tmp_path)
    manifest["nodes"][1]["p2p_port"] = manifest["nodes"][0]["p2p_port"]
    with pytest.raises(RuntimeConfigError, match="must be unique"):
        validate_cluster_config(manifest, tmp_path / "cluster.json")


def test_rejects_node_id_not_bound_to_public_key(tmp_path):
    manifest = _manifest(tmp_path)
    manifest["nodes"][0]["node_id"] = "ocw-node:forged"
    with pytest.raises(RuntimeConfigError, match="does not match"):
        validate_cluster_config(manifest, tmp_path / "cluster.json")


def test_rejects_non_loopback_bind_host(tmp_path):
    manifest = _manifest(tmp_path)
    manifest["nodes"][0]["bind_host"] = "0.0.0.0"
    with pytest.raises(RuntimeConfigError, match="loopback"):
        validate_cluster_config(manifest, tmp_path / "cluster.json")


def test_rejects_path_escape(tmp_path):
    manifest = _manifest(tmp_path)
    manifest["nodes"][0]["state_dir"] = "../../outside"
    with pytest.raises(RuntimeConfigError, match="escapes"):
        validate_cluster_config(manifest, tmp_path / "cluster.json")


def test_requires_exactly_four_validators(tmp_path):
    manifest = _manifest(tmp_path)
    manifest["nodes"].pop()
    with pytest.raises(RuntimeConfigError, match="exactly four"):
        validate_cluster_config(manifest, tmp_path / "cluster.json")


def test_rejects_duplicate_public_keys(tmp_path):
    manifest = _manifest(tmp_path)
    manifest["nodes"][1]["public_key"] = manifest["nodes"][0]["public_key"]
    manifest["nodes"][1]["node_id"] = manifest["nodes"][0]["node_id"]
    with pytest.raises(RuntimeConfigError, match="unique"):
        validate_cluster_config(manifest, tmp_path / "cluster.json")
