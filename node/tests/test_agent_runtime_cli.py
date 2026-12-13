import json
import os
import stat

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.agent_runtime_cli import load_runtime_config, AgentRuntimeConfigError
from ocw_node.one_id import create_one_id, encrypt_private_key, _public_key_text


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
    config_path, identity, controller, _, _ = make_vault(tmp_path, monkeypatch)
    loaded_identity, loaded_key, endpoints, pins, state_path, streams = load_runtime_config(
        config_path, lambda prompt: "correct horse battery staple")
    assert loaded_identity["one_id"] == identity["one_id"]
    assert loaded_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) == controller.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    assert [endpoint.node_id for endpoint in endpoints] == ["node-a"]
    assert set(pins) == {"node-a"}
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o700
    assert streams == ["chat", "events"]


def test_runtime_cli_rejects_weak_key_file_permissions(tmp_path, monkeypatch):
    config_path, _, _, _, key_path = make_vault(tmp_path, monkeypatch)
    os.chmod(key_path, 0o644)
    with pytest.raises(AgentRuntimeConfigError, match="permissions"):
        load_runtime_config(config_path, lambda prompt: "correct horse battery staple")


def test_runtime_cli_rejects_human_identity_and_duplicate_nodes(tmp_path, monkeypatch):
    config_path, _, _, config, _ = make_vault(tmp_path, monkeypatch)
    guardian = Ed25519PrivateKey.generate()
    human_key = Ed25519PrivateKey.generate()
    human = create_one_id("human", human_key, [("guardian-1", guardian.public_key())], 1)
    (tmp_path / "identity.json").write_text(json.dumps(human), encoding="utf-8")
    with pytest.raises(AgentRuntimeConfigError, match="ai_agent"):
        load_runtime_config(config_path, lambda prompt: "correct horse battery staple")
    agent_key = Ed25519PrivateKey.generate()
    agent_guardian = Ed25519PrivateKey.generate()
    agent = create_one_id("ai_agent", agent_key, [("guardian-1", agent_guardian.public_key())], 1)
    (tmp_path / "identity.json").write_text(json.dumps(agent), encoding="utf-8")
    config["nodes"].append(dict(config["nodes"][0]))
    config_path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(AgentRuntimeConfigError, match="unique"):
        load_runtime_config(config_path, lambda prompt: "correct horse battery staple")


def test_runtime_cli_rejects_wrong_passphrase_and_git_worktree_state(tmp_path, monkeypatch):
    config_path, _, _, _, _ = make_vault(tmp_path, monkeypatch)
    with pytest.raises(AgentRuntimeConfigError, match="decryption"):
        load_runtime_config(config_path, lambda prompt: "wrong passphrase value")
    (tmp_path / ".git").mkdir()
    with pytest.raises(AgentRuntimeConfigError, match="Git"):
        load_runtime_config(config_path, lambda prompt: "correct horse battery staple")


def test_agent_identity_vault_uses_external_guardian_public_keys_and_encrypts_controller(tmp_path):
    from ocw_node.agent_runtime_cli import create_agent_identity_vault
    from ocw_node.one_id import decrypt_private_key
    guardians = [Ed25519PrivateKey.generate().public_key() for _ in range(3)]
    public_keys = [_public_key_text(key) for key in guardians]
    passwords = iter(["a sufficiently long passphrase", "a sufficiently long passphrase"])
    result = create_agent_identity_vault(
        tmp_path / "new-vault", "Autonomous Agent", public_keys, 2,
        lambda prompt: next(passwords))
    root = tmp_path / "new-vault"
    identity = json.loads((root / "one-id.json").read_text(encoding="utf-8"))
    assert identity["participant_type"] == "ai_agent"
    assert identity["one_id"] == result["one_id"]
    assert identity["recovery"]["threshold"] == 2
    assert len(identity["recovery"]["guardians"]) == 3
    assert stat.S_IMODE((root / "controller.pk8.pem.enc").stat().st_mode) == 0o600
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    controller = decrypt_private_key(
        (root / "controller.pk8.pem.enc").read_bytes(),
        b"a sufficiently long passphrase")
    assert controller.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) != guardians[0].public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert (root / "agent-runtime-config.template.json").is_file()


def test_guardian_key_vault_keeps_private_key_encrypted_and_returns_public_key_only(tmp_path):
    from ocw_node.agent_runtime_cli import create_guardian_key_vault
    from ocw_node.one_id import decrypt_private_key
    passwords = iter(["guardian secret passphrase", "guardian secret passphrase"])
    result = create_guardian_key_vault(
        tmp_path / "guardian-vault", lambda prompt: next(passwords))
    root = tmp_path / "guardian-vault"
    encrypted_path = root / "guardian.pk8.pem.enc"
    assert encrypted_path.is_file()
    assert stat.S_IMODE(encrypted_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    private_key = decrypt_private_key(
        encrypted_path.read_bytes(), b"guardian secret passphrase")
    assert result["public_key"] == _public_key_text(private_key.public_key())
    assert "private_key" not in result
