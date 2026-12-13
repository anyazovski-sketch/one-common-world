import json
import os
import stat

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.agent_runtime_cli import load_runtime_config, AgentRuntimeConfigError
from cryptography.hazmat.primitives import serialization\nfrom ocw_node.one_id import create_one_id, encrypt_private_key, _public_key_text


def make_vault(tmp_path, monkeypatch):
    controller = Ed25519PrivateKey.generate()
    guardian = Ed25519PrivateKey.generate()
    identity = create_one_id("ai_agent", controller, [("guardian-1", guardian.public_key())], 1)
    (tmp_path / "identity.json").write_text(json.dumps(identity), encoding="utf-8")
    key_path = tmp_path / "controller.enc"
    key_path.write_bytes(encrypt_private_key(controller, b"correct horse battery staple"))
    os.chmod(key_path, 0o600)
    (tmp_path / "ca.pem").write_text("test-ca", encoding="utf-8")
    node_key = Ed25519PrivateKey.generate().public_key()
    config = {
        "identity_file": "identity.json",
        "encrypted_controller_key": "controller.enc",
        "state_directory": "agent-state",
        "streams": ["chat", "events"],
        "ca_file": "ca.pem",
        "nodes": [{
            "node_id": "node-a", "host": "node-a.example.org", "port": 7443,
            "public_key": _public_key_text(node_key),
        }],
    }
    config_path = tmp_path / "agent.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    class TLS:
        minimum_version = None
    monkeypatch.setattr("ocw_node.agent_runtime_cli.ssl.create_default_context", lambda cafile: TLS())
    return config_path, identity, controller, config, key_path


def test_runtime_cli_loads_signed_identity_encrypted_key_and_pinned_tls_nodes(tmp_path, monkeypatch):
    config_path, identity, controller, config, key_path = make_vault(tmp_path, monkeypatch)
    loaded = load_runtime_config(config_path, lambda prompt: "correct horse battery staple")
    loaded_identity, loaded_key, endpoints, pins, state_path, streams = loaded
    assert loaded_identity["one_id"] == identity["one_id"]
    assert loaded_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == controller.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert [endpoint.node_id for endpoint in endpoints] == ["node-a"]
    assert set(pins) == {"node-a"}
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o700
    assert streams == ["chat", "events"]


def test_runtime_cli_rejects_weak_key_file_permissions(tmp_path, monkeypatch):
    config_path, _, _, _, key_path = make_vault(tmp_path, monkeypatch)
    os.chmod(key_path, 0o644)
    with pytest.raises(AgentRuntimeConfigError, match="permissions"):
        load_runtime_config(config_path, lambda prompt: "correct horse battery staple")


def test_runtime_cli_rejects_human_identity_and_unpinned_or_duplicate_nodes(tmp_path, monkeypatch):
    config_path, _, _, config, _ = make_vault(tmp_path, monkeypatch)
    guardian = Ed25519PrivateKey.generate()
    human_key = Ed25519PrivateKey.generate()
    human = create_one_id("human", human_key, [("guardian-1", guardian.public_key())], 1)
    (tmp_path / "identity.json").write_text(json.dumps(human), encoding="utf-8")
    with pytest.raises(AgentRuntimeConfigError, match="ai_agent"):
        load_runtime_config(config_path, lambda prompt: "correct horse battery staple")
    config["nodes"].append(dict(config["nodes"][0]))
    (tmp_path / "identity.json").write_text(json.dumps(make_vault_identity()), encoding="utf-8")
    config_path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(AgentRuntimeConfigError, match="unique"):
        load_runtime_config(config_path, lambda prompt: "correct horse battery staple")


def make_vault_identity():
    key = Ed25519PrivateKey.generate()
    guardian = Ed25519PrivateKey.generate()
    return create_one_id("ai_agent", key, [("guardian-1", guardian.public_key())], 1)


def test_runtime_cli_rejects_wrong_passphrase_and_git_worktree_state(tmp_path, monkeypatch):
    config_path, _, _, config, _ = make_vault(tmp_path, monkeypatch)
    with pytest.raises(AgentRuntimeConfigError, match="decryption"):
        load_runtime_config(config_path, lambda prompt: "wrong passphrase value")
    (tmp_path / ".git").mkdir()
    with pytest.raises(AgentRuntimeConfigError, match="Git"):
        load_runtime_config(config_path, lambda prompt: "correct horse battery staple")
