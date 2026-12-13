import asyncio
import json
import os
import socket
import threading

import pytest

from ocw_node.operator_control import (
    OperatorControlError, validate_operator_config, run_operator_check,
)


def config(tmp_path, peers=None):
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    key = tmp_path / "validator.key"
    key.write_text("test-only-placeholder")
    os.chmod(key, 0o600)
    peer_list = peers if peers is not None else []
    return {
        "protocol": "ocw-operator-control", "protocol_version": "0.1.0",
        "operator_id": "operator-a", "network_id": "ocw-test",
        "genesis_hash": "a" * 64, "node_id": "node-a", "role": "observer",
        "listen_host": "127.0.0.1", "listen_port": 22000,
        "state_dir": "state", "private_key_file": "validator.key",
        "public_key": "pub-a", "peers": peer_list,
    }


def peer(op, node, host, port, key):
    return {"operator_id": op, "node_id": node, "host": host, "port": port,
            "public_key": key, "network_id": "ocw-test", "genesis_hash": "a" * 64}


def test_validator_requires_three_distinct_genesis_pinned_peers(tmp_path):
    doc = config(tmp_path, [peer("b", "b", "127.0.0.1", 22001, "pub-b")])
    doc["role"] = "validator"
    with pytest.raises(OperatorControlError, match="three independently pinned"):
        validate_operator_config(doc, tmp_path / "operator.json")


def test_rejects_duplicate_operator_key_or_genesis_mismatch(tmp_path):
    doc = config(tmp_path, [peer("b", "b", "127.0.0.1", 22001, "pub-a")])
    with pytest.raises(OperatorControlError, match="unique"):
        validate_operator_config(doc, tmp_path / "operator.json")
    doc = config(tmp_path, [peer("b", "b", "127.0.0.1", 22001, "pub-b")])
    doc["peers"][0]["genesis_hash"] = "b" * 64
    with pytest.raises(OperatorControlError, match="same network and Genesis"):
        validate_operator_config(doc, tmp_path / "operator.json")


def test_rejects_path_escape_and_loopback_validator_advertisement(tmp_path):
    doc = config(tmp_path)
    doc["private_key_file"] = "../outside.key"
    with pytest.raises(OperatorControlError, match="escapes"):
        validate_operator_config(doc, tmp_path / "operator.json")
    doc = config(tmp_path)
    doc["role"] = "validator"
    doc["listen_host"] = "localhost"
    with pytest.raises(OperatorControlError, match="publicly reachable"):
        validate_operator_config(doc, tmp_path / "operator.json")


def test_probe_reports_tcp_reachability_without_claiming_identity(tmp_path):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]
    thread = threading.Thread(target=lambda: server.accept()[0].close(), daemon=True)
    thread.start()
    doc = config(tmp_path, [peer("b", "b", "127.0.0.1", port, "pub-b")])
    normalized = validate_operator_config(doc, tmp_path / "operator.json")
    report = asyncio.run(run_operator_check(normalized, 1))
    server.close()
    assert report["status"] == "ready"
    assert report["peers"][0]["reachable"] is True
    assert report["peers"][0]["verification"] == "tcp_only_not_cryptographic"


def test_private_key_permissions_fail_closed(tmp_path):
    doc = config(tmp_path)
    os.chmod(tmp_path / "validator.key", 0o644)
    normalized = validate_operator_config(doc, tmp_path / "operator.json")
    report = asyncio.run(run_operator_check(normalized, 0.5))
    assert report["status"] == "not_ready"
    assert next(x for x in report["checks"] if x["name"] == "private_key_permissions")["ok"] is False
