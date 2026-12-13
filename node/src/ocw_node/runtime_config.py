"""Portable, fail-closed configuration preflight for a local OCW validator cluster.

This module validates deployment intent only. It deliberately does not create
validator keys, open network ports, or start a P2P/BFT node.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .crypto import strict_json_loads
from .p2p import node_id_for_key


class RuntimeConfigError(ValueError):
    """Invalid or unsafe portable runtime configuration."""


def _decode_public_key(value: Any, label: str) -> Ed25519PublicKey:
    if not isinstance(value, str) or not value.isascii():
        raise RuntimeConfigError(label + " must be an unpadded base64url Ed25519 key")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise RuntimeConfigError(label + " is not valid base64url") from exc
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise RuntimeConfigError(label + " must encode exactly 32 canonical bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def _safe_relative_path(value: Any, label: str, base: Path) -> Path:
    if not isinstance(value, str) or not value or Path(value).is_absolute():
        raise RuntimeConfigError(label + " must be a non-empty relative path")
    candidate = (base / value).resolve()
    try:
        candidate.relative_to(base.resolve())
    except ValueError as exc:
        raise RuntimeConfigError(label + " escapes the configured cluster directory") from exc
    return candidate


def validate_cluster_config(document: Any, config_path: str | Path) -> dict[str, Any]:
    """Validate a four-validator cluster manifest and return a safe summary."""
    if not isinstance(document, Mapping) or set(document) != {
        "protocol", "protocol_version", "network_id", "data_root", "nodes"
    }:
        raise RuntimeConfigError("cluster manifest has missing or unknown top-level fields")
    if document["protocol"] != "ocw-portable-cluster" or document["protocol_version"] != "0.1.0":
        raise RuntimeConfigError("unsupported portable cluster manifest protocol")
    network_id = document["network_id"]
    if (not isinstance(network_id, str) or not network_id.isascii()
            or not 1 <= len(network_id) <= 64
            or any(not (ch.isalnum() or ch in "-_") for ch in network_id)):
        raise RuntimeConfigError("network_id must contain 1-64 ASCII letters, digits, '-' or '_'")

    base = Path(config_path).resolve().parent
    data_root = _safe_relative_path(document["data_root"], "data_root", base)
    nodes = document["nodes"]
    if not isinstance(nodes, list) or len(nodes) != 4:
        raise RuntimeConfigError("portable qualification cluster must define exactly four validators")

    normalized = []
    node_ids: set[str] = set()
    validator_ids: set[str] = set()
    ports: set[int] = set()
    state_dirs: set[Path] = set()
    key_files: set[Path] = set()
    public_keys: set[bytes] = set()

    required = {
        "node_id", "validator_id", "public_key", "private_key_file",
        "p2p_port", "state_dir", "bind_host",
    }
    for index, node in enumerate(nodes):
        label = "nodes[" + str(index) + "]"
        if not isinstance(node, Mapping) or set(node) != required:
            raise RuntimeConfigError(label + " has missing or unknown fields")
        node_id = node["node_id"]
        validator_id = node["validator_id"]
        bind_host = node["bind_host"]
        if not isinstance(node_id, str) or not node_id.startswith("ocw-node:"):
            raise RuntimeConfigError(label + ".node_id must be a derived OCW node identity")
        if not isinstance(validator_id, str) or not validator_id.isascii() or not validator_id:
            raise RuntimeConfigError(label + ".validator_id must be a non-empty ASCII string")
        if not isinstance(bind_host, str) or bind_host not in {"127.0.0.1", "::1"}:
            raise RuntimeConfigError(label + ".bind_host must be loopback for the laptop qualification profile")
        port = node["p2p_port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise RuntimeConfigError(label + ".p2p_port must be an integer from 1 to 65535")
        public_key = _decode_public_key(node["public_key"], label + ".public_key")
        derived_node_id = node_id_for_key(public_key)
        if node_id != derived_node_id:
            raise RuntimeConfigError(label + ".node_id does not match its Ed25519 public key")
        raw_key = public_key.public_bytes_raw() if hasattr(public_key, "public_bytes_raw") else None
        if raw_key is None:
            from cryptography.hazmat.primitives import serialization
            raw_key = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        state_dir = _safe_relative_path(node["state_dir"], label + ".state_dir", data_root)
        key_file = _safe_relative_path(node["private_key_file"], label + ".private_key_file", base)

        if node_id in node_ids or validator_id in validator_ids or port in ports:
            raise RuntimeConfigError("node IDs, validator IDs and P2P ports must be unique")
        if state_dir in state_dirs or key_file in key_files or raw_key in public_keys:
            raise RuntimeConfigError("state directories, private-key paths and public keys must be unique")
        node_ids.add(node_id)
        validator_ids.add(validator_id)
        ports.add(port)
        state_dirs.add(state_dir)
        key_files.add(key_file)
        public_keys.add(raw_key)
        normalized.append({
            "node_id": node_id, "validator_id": validator_id,
            "p2p_port": port, "bind_host": bind_host,
            "state_dir": str(state_dir), "private_key_file": str(key_file),
        })

    return {
        "status": "valid",
        "network_id": network_id,
        "validator_count": len(normalized),
        "data_root": str(data_root),
        "nodes": sorted(normalized, key=lambda item: item["validator_id"]),
        "runtime_started": False,
        "warning": "Configuration preflight only; no keys were loaded and no validator process was started.",
    }


def load_cluster_config(path: str | Path) -> dict[str, Any]:
    config_path = Path(path).resolve()
    try:
        document = strict_json_loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeConfigError("cannot read strict JSON cluster manifest: " + str(exc)) from exc
    return validate_cluster_config(document, config_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ocw-node", description="ONE COMMON WORLD portable node tools")
    subparsers = parser.add_subparsers(dest="command", required=True)
    validate = subparsers.add_parser("validate-config", help="validate a four-validator cluster manifest")
    validate.add_argument("manifest", help="path to the portable cluster JSON manifest")
    args = parser.parse_args(argv)
    try:
        report = load_cluster_config(args.manifest)
    except RuntimeConfigError as exc:
        print("INVALID: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
