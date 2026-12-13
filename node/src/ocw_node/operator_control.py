"""Independent-operator host preflight and TCP reachability monitor.

This tool reports operational prerequisites only. A successful TCP probe is not
cryptographic peer authentication, BFT finality, or proof of operator independence.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import ipaddress
import os
import socket
import stat
import sys
import time
from pathlib import Path
from typing import Any, Mapping

from .crypto import strict_json_loads


class OperatorControlError(ValueError):
    """Invalid or unsafe operator-control configuration."""


def _valid_host(value: Any, label: str, allow_loopback: bool = False) -> str:
    if not isinstance(value, str) or not value or value in {"0.0.0.0", "::", "localhost"}:
        raise OperatorControlError(label + " must be a reachable DNS name or address")
    try:
        records = socket.getaddrinfo(value, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OperatorControlError(label + " cannot be resolved") from exc
    if not allow_loopback:
        for record in records:
            try:
                if ipaddress.ip_address(record[4][0]).is_loopback:
                    raise OperatorControlError(label + " must not resolve to loopback for an independent validator")
            except ValueError:
                continue
    return value


def validate_operator_config(document: Any, config_path: str | Path) -> dict[str, Any]:
    required = {
        "protocol", "protocol_version", "operator_id", "network_id", "genesis_hash",
        "node_id", "role", "listen_host", "listen_port", "state_dir",
        "private_key_file", "public_key", "peers",
    }
    if not isinstance(document, Mapping) or set(document) != required:
        raise OperatorControlError("operator config has missing or unknown fields")
    if document["protocol"] != "ocw-operator-control" or document["protocol_version"] != "0.1.0":
        raise OperatorControlError("unsupported operator-control protocol")
    for field in ("operator_id", "network_id", "node_id"):
        value = document[field]
        if not isinstance(value, str) or not value or len(value) > 128:
            raise OperatorControlError(field + " must be a non-empty string of at most 128 characters")
    digest = document["genesis_hash"]
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise OperatorControlError("genesis_hash must be a lowercase SHA-256 digest")
    if not isinstance(document["role"], str) or document["role"] not in {"validator", "observer", "gateway"}:
        raise OperatorControlError("role must be validator, observer, or gateway")
    host = _valid_host(document["listen_host"], "listen_host", allow_loopback=document["role"] != "validator")
    port = document["listen_port"]
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise OperatorControlError("listen_port must be an integer from 1 to 65535")

    base = Path(config_path).resolve().parent
    def safe_path(field: str) -> Path:
        value = document[field]
        if not isinstance(value, str) or not value or Path(value).is_absolute():
            raise OperatorControlError(field + " must be a non-empty relative path")
        path = (base / value).resolve()
        try:
            path.relative_to(base)
        except ValueError as exc:
            raise OperatorControlError(field + " escapes the config directory") from exc
        return path

    state_dir, key_file = safe_path("state_dir"), safe_path("private_key_file")
    public_key = document["public_key"]
    if not isinstance(public_key, str) or not public_key:
        raise OperatorControlError("public_key must be the pinned Ed25519 public key")
    peers = document["peers"]
    if not isinstance(peers, list) or len(peers) > 32:
        raise OperatorControlError("peers must be a list of at most 32 entries")
    seen_ops, seen_nodes, seen_endpoints, seen_keys = set(), set(), set(), {public_key}
    normalized = []
    for index, peer in enumerate(peers):
        if not isinstance(peer, Mapping) or set(peer) != {
            "operator_id", "node_id", "host", "port", "public_key", "network_id", "genesis_hash"
        }:
            raise OperatorControlError(f"peers[{index}] has missing or unknown fields")
        op, node, key = peer["operator_id"], peer["node_id"], peer["public_key"]
        if not all(isinstance(x, str) and x for x in (op, node, key)):
            raise OperatorControlError(f"peers[{index}] identity fields must be non-empty strings")
        if op == document["operator_id"] or node == document["node_id"]:
            raise OperatorControlError("peer list must not contain this operator or node")
        if op in seen_ops or node in seen_nodes or key in seen_keys:
            raise OperatorControlError("operator IDs, node IDs, and public keys must be unique")
        if peer["network_id"] != document["network_id"] or peer["genesis_hash"] != digest:
            raise OperatorControlError("every peer must be pinned to the same network and Genesis")
        peer_host = _valid_host(peer["host"], f"peers[{index}].host", allow_loopback=document["role"] != "validator")
        peer_port = peer["port"]
        if isinstance(peer_port, bool) or not isinstance(peer_port, int) or not 1 <= peer_port <= 65535:
            raise OperatorControlError(f"peers[{index}].port is invalid")
        endpoint = (peer_host, peer_port)
        if endpoint in seen_endpoints or endpoint == (host, port):
            raise OperatorControlError("peer endpoints must be unique and must not equal local endpoint")
        seen_ops.add(op); seen_nodes.add(node); seen_keys.add(key); seen_endpoints.add(endpoint)
        normalized.append({"operator_id": op, "node_id": node, "host": peer_host,
                           "port": peer_port, "public_key": key})
    if document["role"] == "validator" and len(normalized) < 3:
        raise OperatorControlError("a four-validator deployment requires three independently pinned peers")
    return {
        "operator_id": document["operator_id"], "network_id": document["network_id"],
        "genesis_hash": digest, "node_id": document["node_id"], "role": document["role"],
        "listen_host": host, "listen_port": port, "state_dir": state_dir,
        "private_key_file": key_file, "peers": normalized,
    }


def load_operator_config(path: str | Path) -> dict[str, Any]:
    config_path = Path(path).resolve()
    try:
        document = strict_json_loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise OperatorControlError("cannot read operator config: " + str(exc)) from exc
    return validate_operator_config(document, config_path)


def _local_checks(config: Mapping[str, Any]) -> list[dict[str, Any]]:
    checks = []
    state = Path(config["state_dir"])
    key = Path(config["private_key_file"])
    checks.append({"name": "state_directory", "ok": state.is_dir(),
                   "detail": "exists" if state.is_dir() else "missing; create it with owner-only permissions"})
    if key.exists():
        mode = stat.S_IMODE(key.stat().st_mode)
        ok = not (mode & 0o077) and key.is_file()
        checks.append({"name": "private_key_permissions", "ok": ok,
                       "detail": oct(mode) + (" owner-only" if ok else " group/other access is forbidden")})
    else:
        checks.append({"name": "private_key_file", "ok": False, "detail": "missing; key generation is intentionally not performed"})
    return checks


async def _probe_peer(peer: Mapping[str, Any], timeout: float) -> dict[str, Any]:
    started = time.monotonic()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(peer["host"], peer["port"]), timeout=timeout
        )
        writer.close()
        await writer.wait_closed()
        return {"operator_id": peer["operator_id"], "node_id": peer["node_id"],
                "reachable": True, "latency_ms": round((time.monotonic()-started)*1000, 2),
                "verification": "tcp_only_not_cryptographic"}
    except (OSError, asyncio.TimeoutError) as exc:
        return {"operator_id": peer["operator_id"], "node_id": peer["node_id"],
                "reachable": False, "error": str(exc)[:180],
                "verification": "tcp_only_not_cryptographic"}


async def run_operator_check(config: Mapping[str, Any], timeout: float = 3.0) -> dict[str, Any]:
    local = _local_checks(config)
    peers = await asyncio.gather(*(_probe_peer(peer, timeout) for peer in config["peers"]))
    reachable = sum(1 for peer in peers if peer["reachable"])
    required = 3 if config["role"] == "validator" else min(1, len(peers))
    peer_ok = reachable >= required
    checks = local + [{"name": "peer_reachability", "ok": peer_ok,
                       "detail": f"{reachable}/{len(peers)} peers reachable; required {required}"}]
    return {"status": "ready" if all(item["ok"] for item in checks) else "not_ready",
            "operator_id": config["operator_id"], "node_id": config["node_id"],
            "network_id": config["network_id"], "genesis_hash": config["genesis_hash"],
            "checks": checks, "peers": peers,
            "limitations": ["TCP reachability is not cryptographic peer authentication",
                            "This check does not prove BFT finality or independent legal control",
                            "No keys, services, firewall rules, or cloud resources are created"]}


async def _watch(config: Mapping[str, Any], interval: float, timeout: float) -> int:
    while True:
        report = await run_operator_check(config, timeout)
        print(json.dumps(report, sort_keys=True), flush=True)
        if report["status"] != "ready":
            return_code = 1
        else:
            return_code = 0
        await asyncio.sleep(interval)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ocw-operator-check")
    parser.add_argument("--config", required=True)
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--interval", type=float, default=30.0)
    args = parser.parse_args(argv)
    try:
        if not 0.1 <= args.timeout <= 30 or not 1 <= args.interval <= 3600:
            raise OperatorControlError("timeout or interval is outside the permitted range")
        config = load_operator_config(args.config)
        if args.watch:
            asyncio.run(_watch(config, args.interval, args.timeout))
            return 0
        report = asyncio.run(run_operator_check(config, args.timeout))
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["status"] == "ready" else 2
    except (OperatorControlError, OSError, ValueError) as exc:
        print("NOT READY: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
