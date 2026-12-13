"""Standalone command-line launcher for a securely provisioned AI agent."""
from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import ssl
import stat
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .agent_runtime import AgentRuntime
from .agent_autonomous_maintenance import AgentAutonomousNetworkMaintenance
from .agent_network_adapter import AgentSessionNetworkAdapter
from .agent_session_failover import AgentNodeEndpoint, AgentSessionFailoverClient
from .crypto import strict_json_loads
from .one_id import (create_one_id, decrypt_private_key, encrypt_private_key,
                     verify_one_id, _public_key_from_text, _public_key_text)


class AgentRuntimeConfigError(ValueError):
    pass


def _private_file(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise AgentRuntimeConfigError(f"private key must be a regular, non-symlink file: {path}")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise AgentRuntimeConfigError(f"private key permissions must be 0600 or stricter: {path}")
    return path.read_bytes()


def _reject_git_tree(path: Path) -> None:
    candidate = path if path.exists() else path.parent
    for parent in (candidate, *candidate.parents):
        if (parent / ".git").exists():
            raise AgentRuntimeConfigError("agent state must be outside every Git working tree")


def load_runtime_config(config_path: str | Path, password_provider=getpass.getpass):
    config_file = Path(config_path).expanduser().resolve()
    try:
        raw = config_file.read_bytes()
        config = strict_json_loads(raw)
    except Exception as exc:
        raise AgentRuntimeConfigError("cannot read strict JSON runtime configuration") from exc
    required = {"identity_file", "encrypted_controller_key", "state_directory",
                "streams", "ca_file", "nodes"}
    if not isinstance(config, dict) or set(config) != required:
        raise AgentRuntimeConfigError("configuration must contain exactly: " + ", ".join(sorted(required)))
    base = config_file.parent
    def resolve(name: str) -> Path:
        value = config[name]
        if not isinstance(value, str) or not value:
            raise AgentRuntimeConfigError(f"{name} must be a non-empty path")
        return (base / value).resolve() if not Path(value).is_absolute() else Path(value).resolve()

    identity_path = resolve("identity_file")
    key_path = resolve("encrypted_controller_key")
    ca_path = resolve("ca_file")
    state_path = resolve("state_directory")
    try:
        identity = strict_json_loads(identity_path.read_bytes())
    except Exception as exc:
        raise AgentRuntimeConfigError("cannot parse ONE ID document") from exc
    if not isinstance(identity, dict) or not verify_one_id(identity):
        raise AgentRuntimeConfigError("ONE ID signature or structure is invalid")
    if identity.get("participant_type") != "ai_agent":
        raise AgentRuntimeConfigError("standalone agent runtime requires participant_type=ai_agent")
    encrypted = _private_file(key_path)
    if len(encrypted) > 1024 * 1024:
        raise AgentRuntimeConfigError("encrypted controller key file is unexpectedly large")
    passphrase = password_provider("ONE ID controller key passphrase: ")
    if not isinstance(passphrase, str) or len(passphrase) < 14:
        raise AgentRuntimeConfigError("controller key passphrase must contain at least 14 characters")
    try:
        controller = decrypt_private_key(encrypted, passphrase.encode("utf-8"))
    except Exception as exc:
        raise AgentRuntimeConfigError("controller key decryption failed") from exc
    if not ca_path.is_file():
        raise AgentRuntimeConfigError("TLS CA certificate file does not exist")
    tls_context = ssl.create_default_context(cafile=str(ca_path))
    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
    streams = config["streams"]
    if (not isinstance(streams, list) or not streams
            or any(not isinstance(item, str) or not item for item in streams)
            or len(set(streams)) != len(streams)):
        raise AgentRuntimeConfigError("streams must be a non-empty unique string array")
    nodes = config["nodes"]
    if not isinstance(nodes, list) or not nodes:
        raise AgentRuntimeConfigError("at least one pinned node is required")
    endpoints = []
    pins = {}
    for item in nodes:
        if not isinstance(item, dict) or set(item) != {"node_id", "host", "port", "public_key"}:
            raise AgentRuntimeConfigError("each node must contain node_id, host, port and public_key")
        node_id = item["node_id"]
        if not isinstance(node_id, str) or not node_id or node_id in pins:
            raise AgentRuntimeConfigError("node IDs must be unique non-empty strings")
        try:
            public_key = _public_key_from_text(item["public_key"])
            endpoint = AgentNodeEndpoint(node_id, item["host"], item["port"], public_key, tls_context)
        except Exception as exc:
            raise AgentRuntimeConfigError(f"invalid pinned node entry: {node_id}") from exc
        endpoints.append(endpoint)
        pins[node_id] = public_key
    _reject_git_tree(state_path)
    state_path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(state_path, 0o700)
    if stat.S_IMODE(state_path.stat().st_mode) & 0o077:
        raise AgentRuntimeConfigError("agent state directory permissions must be 0700")
    return identity, controller, endpoints, pins, state_path, streams




def create_guardian_key_vault(directory: str | Path,
                              password_provider=getpass.getpass) -> dict[str, Any]:
    """Create one guardian keypair; only its public key is returned to the caller."""
    root = Path(directory).expanduser().resolve()
    _reject_git_tree(root)
    if root.exists():
        if not root.is_dir() or any(root.iterdir()):
            raise AgentRuntimeConfigError("guardian vault destination must be new or empty")
    else:
        root.mkdir(parents=True, mode=0o700)
    os.chmod(root, 0o700)
    key = Ed25519PrivateKey.generate()
    password = password_provider("New guardian key passphrase (minimum 14 characters): ")
    confirmation = password_provider("Confirm guardian key passphrase: ")
    if not isinstance(password, str) or len(password) < 14 or password != confirmation:
        raise AgentRuntimeConfigError("passphrases must match and contain at least 14 characters")
    encrypted = encrypt_private_key(key, password.encode("utf-8"))
    path = root / "guardian.pk8.pem.enc"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(encrypted)
        stream.flush()
        os.fsync(stream.fileno())
    return {"directory": str(root), "encrypted_key_file": str(path),
            "public_key": _public_key_text(key.public_key())}


def create_agent_identity_vault(directory: str | Path, display_name: str,
                                guardian_public_keys: list[str], recovery_threshold: int,
                                password_provider=getpass.getpass) -> dict[str, Any]:
    """Provision an AI ONE ID; guardian private keys remain with their custodians."""
    if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 128:
        raise AgentRuntimeConfigError("display_name must contain 1..128 characters")
    if not isinstance(guardian_public_keys, list) or not 2 <= len(guardian_public_keys) <= 7:
        raise AgentRuntimeConfigError("provide 2..7 independent guardian public keys")
    if (isinstance(recovery_threshold, bool) or not isinstance(recovery_threshold, int)
            or not 2 <= recovery_threshold <= len(guardian_public_keys)):
        raise AgentRuntimeConfigError("recovery threshold must be between 2 and guardian count")
    try:
        guardians = [(f"guardian-{i + 1}", _public_key_from_text(value))
                     for i, value in enumerate(guardian_public_keys)]
    except Exception as exc:
        raise AgentRuntimeConfigError("guardian public key is malformed") from exc
    if len(set(guardian_public_keys)) != len(guardian_public_keys):
        raise AgentRuntimeConfigError("guardian public keys must be distinct")
    root = Path(directory).expanduser().resolve()
    _reject_git_tree(root)
    if root.exists():
        if not root.is_dir() or any(root.iterdir()):
            raise AgentRuntimeConfigError("vault destination must be new or empty")
    else:
        root.mkdir(parents=True, mode=0o700)
    os.chmod(root, 0o700)
    controller = Ed25519PrivateKey.generate()
    document = create_one_id("ai_agent", controller, guardians, recovery_threshold,
                             display_name=display_name.strip())
    password = password_provider("New controller key passphrase (minimum 14 characters): ")
    confirmation = password_provider("Confirm controller key passphrase: ")
    if not isinstance(password, str) or len(password) < 14 or password != confirmation:
        raise AgentRuntimeConfigError("passphrases must match and contain at least 14 characters")
    encrypted = encrypt_private_key(controller, password.encode("utf-8"))
    files = []
    try:
        key_path = root / "controller.pk8.pem.enc"
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encrypted)
            stream.flush()
            os.fsync(stream.fileno())
        files.append(key_path)
        identity_path = root / "one-id.json"
        fd = os.open(identity_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(document, stream, ensure_ascii=False, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        files.append(identity_path)
        template = {
            "identity_file": "one-id.json",
            "encrypted_controller_key": "controller.pk8.pem.enc",
            "state_directory": "agent-state",
            "streams": ["agent-chat"],
            "ca_file": "network-ca.pem",
            "nodes": [],
        }
        config_path = root / "agent-runtime-config.template.json"
        fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(template, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        files.append(config_path)
    except Exception:
        for path in files:
            try:
                path.unlink()
            except OSError:
                pass
        raise
    return {"one_id": document["one_id"], "directory": str(root),
            "identity_file": str(identity_path), "encrypted_key_file": str(key_path),
            "config_template": str(config_path)}


async def _run(config_path: str) -> None:
    identity, controller, endpoints, pins, state_path, streams = load_runtime_config(config_path)
    failover = AgentSessionFailoverClient(
        identity, controller, endpoints, trusted_node_keys=pins)
    runtime = AgentRuntime(
        identity_document=identity,
        controller_key=controller,
        failover_client=failover,
        state_directory=state_path,
        streams=streams,
    )
    network = AgentSessionNetworkAdapter(
        one_id=identity["one_id"], streams=streams,
        store=runtime.delivery_store, session_client=failover)
    runtime.maintenance = AgentAutonomousNetworkMaintenance(
        failover, discovery_refresh=network.refresh_discovery,
        delivery_cycle=network.delivery_cycle, recovery_cycle=network.recovery_cycle)
    print(json.dumps({
        "status": "starting",
        "one_id": identity["one_id"],
        "participant_type": "ai_agent",
        "trusted_nodes": [endpoint.node_id for endpoint in endpoints],
        "state_directory": str(state_path),
    }, ensure_ascii=False))
    try:
        async with runtime:
            while True:
                await asyncio.sleep(5)
                status = runtime.status()
                print(json.dumps(status, ensure_ascii=False, default=str))
    finally:
        await runtime.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision or run a ONE COMMON WORLD AI agent")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="create an AI ONE ID and encrypted local key vault")
    init.add_argument("--directory", required=True)
    init.add_argument("--display-name", required=True)
    init.add_argument("--guardian-public-key", action="append", required=True,
                      help="independent guardian Ed25519 public key (base64url); repeat 2..7 times")
    init.add_argument("--recovery-threshold", type=int, default=2)
    guardian = sub.add_parser("guardian-keygen", help="create an independently held recovery guardian key")
    guardian.add_argument("--directory", required=True)
    run = sub.add_parser("run", help="run an AI agent using a configured, pinned network")
    run.add_argument("--config", required=True, help="path to runtime JSON configuration")
    args = parser.parse_args()
    try:
        if args.command == "guardian-keygen":
            result = create_guardian_key_vault(args.directory)
            print(json.dumps({
                "status": "created",
                **result,
                "notice": "Share only public_key with the AI ONE ID owner. Keep the encrypted private key and passphrase under independent custody.",
            }, ensure_ascii=False, indent=2))
        elif args.command == "init":
            result = create_agent_identity_vault(
                args.directory, args.display_name, args.guardian_public_key,
                args.recovery_threshold)
            print(json.dumps({
                "status": "created",
                **result,
                "next_step": "Copy agent-runtime-config.template.json, add the trusted CA and pinned node entries, then run ocw-agent-runtime run --config <file>.",
                "guardian_notice": "Guardian private keys must remain with independent custodians; only public keys were used here.",
            }, ensure_ascii=False, indent=2))
        else:
            asyncio.run(_run(args.config))
    except KeyboardInterrupt:
        print()
        print("ONE Agent Runtime stopped.")
    except Exception as exc:
        parser.exit(2, f"ocw-agent-runtime: {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    main()
