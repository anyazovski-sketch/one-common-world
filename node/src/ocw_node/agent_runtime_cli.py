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

from .agent_runtime import AgentRuntime
from .agent_session_failover import AgentNodeEndpoint, AgentSessionFailoverClient
from .crypto import strict_json_loads
from .one_id import decrypt_private_key, verify_one_id, _public_key_from_text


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
    parser = argparse.ArgumentParser(
        description="Run a ONE COMMON WORLD AI agent using a signed ONE ID and pinned TLS nodes")
    parser.add_argument("run", choices=["run"])
    parser.add_argument("--config", required=True, help="path to public JSON runtime configuration")
    args = parser.parse_args()
    try:
        asyncio.run(_run(args.config))
    except KeyboardInterrupt:
        print("\nONE Agent Runtime stopped.")
    except Exception as exc:
        parser.exit(2, f"ocw-agent-runtime: {type(exc).__name__}: {exc}\n")


if __name__ == "__main__":
    main()
