"""Public network bootstrap artifacts and signed, non-admitting node join requests.

A bootstrap manifest is anchored to a verified unanimous Genesis ceremony.
A join request proves control of a node key but never grants trust or validator
membership; admission remains an explicit network governance/BFT operation.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto import strict_json_loads, raw_public_key_bytes
from .genesis_ceremony import GenesisCeremonyError, verify_genesis_ceremony_certificate
from .p2p import node_id_for_key


class NetworkBootstrapError(ValueError):
    """Invalid Genesis-anchored bootstrap or node join artifact."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: Any, label: str) -> bytes:
    if not isinstance(value, str) or not value.isascii():
        raise NetworkBootstrapError(label + " must be canonical base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise NetworkBootstrapError(label + " is invalid base64url") from exc
    if _b64e(raw) != value:
        raise NetworkBootstrapError(label + " is not canonical base64url")
    return raw


def build_bootstrap_manifest(ceremony_certificate: Mapping[str, Any],
                             seed_nodes: list[Mapping[str, Any]]) -> dict[str, Any]:
    try:
        verified = verify_genesis_ceremony_certificate(ceremony_certificate)
    except (GenesisCeremonyError, TypeError, ValueError) as exc:
        raise NetworkBootstrapError("Genesis ceremony certificate is invalid: " + str(exc)) from exc
    genesis = ceremony_certificate["genesis"]
    validator_keys = ceremony_certificate["initial_validators"]
    if not isinstance(seed_nodes, list) or len(seed_nodes) != len(validator_keys):
        raise NetworkBootstrapError("bootstrap requires one seed endpoint for every initial validator")
    seeds = []
    seen_validators: set[str] = set()
    seen_node_ids: set[str] = set()
    for item in seed_nodes:
        if not isinstance(item, Mapping) or set(item) != {"validator_id", "host", "port"}:
            raise NetworkBootstrapError("each seed must contain exactly validator_id, host and port")
        validator_id, host, port = item["validator_id"], item["host"], item["port"]
        if validator_id not in validator_keys or validator_id in seen_validators:
            raise NetworkBootstrapError("seed validator IDs must uniquely cover the initial validator set")
        if not isinstance(host, str) or not host or len(host) > 253:
            raise NetworkBootstrapError("seed host is invalid")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise NetworkBootstrapError("seed port must be 1..65535")
        public_raw = _b64d(validator_keys[validator_id], "validator public key")
        if len(public_raw) != 32:
            raise NetworkBootstrapError("validator public key must contain 32 bytes")
        public = Ed25519PublicKey.from_public_bytes(public_raw)
        node_id = node_id_for_key(public)
        if node_id in seen_node_ids:
            raise NetworkBootstrapError("initial validator node keys must be distinct")
        seeds.append({"validator_id": validator_id, "node_id": node_id,
                      "public_key": validator_keys[validator_id], "host": host, "port": port})
        seen_validators.add(validator_id)
        seen_node_ids.add(node_id)
    if seen_validators != set(validator_keys):
        raise NetworkBootstrapError("seed list does not cover every initial validator")
    manifest = {
        "protocol": "ocw-public-network-bootstrap",
        "protocol_version": "0.1.0",
        "network_id": verified["network_id"],
        "genesis_hash": verified["genesis_hash"],
        "ceremony_digest": verified["proposal_digest"],
        "fault_tolerance": genesis["validator_fault_tolerance"],
        "validator_count": len(validator_keys),
        "seeds": sorted(seeds, key=lambda x: x["validator_id"]),
    }
    # Re-run the same strict checks before returning public bootstrap material.
    verify_bootstrap_manifest(manifest, ceremony_certificate,
                              expected_ceremony_digest=verified["proposal_digest"])
    return manifest


def verify_bootstrap_manifest(manifest: Mapping[str, Any],
                              ceremony_certificate: Mapping[str, Any],
                              expected_ceremony_digest: str) -> dict[str, Any]:
    required = {"protocol", "protocol_version", "network_id", "genesis_hash",
                "ceremony_digest", "fault_tolerance", "validator_count", "seeds"}
    if not isinstance(manifest, Mapping) or set(manifest) != required:
        raise NetworkBootstrapError("bootstrap manifest has missing or unknown fields")
    if manifest["protocol"] != "ocw-public-network-bootstrap" or manifest["protocol_version"] != "0.1.0":
        raise NetworkBootstrapError("unsupported public bootstrap protocol")
    try:
        verified = verify_genesis_ceremony_certificate(
            ceremony_certificate, expected_ceremony_digest)
    except (GenesisCeremonyError, TypeError, ValueError) as exc:
        raise NetworkBootstrapError("pinned Genesis ceremony is invalid") from exc
    genesis = ceremony_certificate["genesis"]
    validators = ceremony_certificate["initial_validators"]
    if (manifest["network_id"] != verified["network_id"]
            or manifest["genesis_hash"] != verified["genesis_hash"]
            or manifest["ceremony_digest"] != verified["proposal_digest"]
            or manifest["fault_tolerance"] != genesis["validator_fault_tolerance"]
            or manifest["validator_count"] != len(validators)):
        raise NetworkBootstrapError("bootstrap manifest does not match pinned Genesis")
    seeds = manifest["seeds"]
    if not isinstance(seeds, list) or len(seeds) != len(validators):
        raise NetworkBootstrapError("bootstrap must list every initial validator seed")
    seen_validators: set[str] = set()
    seen_nodes: set[str] = set()
    seen_endpoints: set[tuple[str, int]] = set()
    for seed in seeds:
        if not isinstance(seed, Mapping) or set(seed) != {
            "validator_id", "node_id", "public_key", "host", "port"
        }:
            raise NetworkBootstrapError("malformed bootstrap seed")
        validator_id = seed["validator_id"]
        if validator_id not in validators or validator_id in seen_validators:
            raise NetworkBootstrapError("bootstrap contains unknown or duplicate validator")
        if seed["public_key"] != validators[validator_id]:
            raise NetworkBootstrapError("seed public key differs from Genesis validator key")
        raw = _b64d(seed["public_key"], "seed public key")
        if len(raw) != 32:
            raise NetworkBootstrapError("seed public key must contain 32 bytes")
        public = Ed25519PublicKey.from_public_bytes(raw)
        if seed["node_id"] != node_id_for_key(public):
            raise NetworkBootstrapError("seed node ID does not match its public key")
        if not isinstance(seed["host"], str) or not seed["host"] or len(seed["host"]) > 253:
            raise NetworkBootstrapError("seed host is invalid")
        port = seed["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise NetworkBootstrapError("seed port is invalid")
        endpoint = (seed["host"], port)
        if seed["node_id"] in seen_nodes or endpoint in seen_endpoints:
            raise NetworkBootstrapError("bootstrap node IDs and endpoints must be unique")
        seen_validators.add(validator_id)
        seen_nodes.add(seed["node_id"])
        seen_endpoints.add(endpoint)
    if seen_validators != set(validators):
        raise NetworkBootstrapError("bootstrap does not include every initial validator")
    return {"status": "valid", "network_id": verified["network_id"],
            "genesis_hash": verified["genesis_hash"],
            "ceremony_digest": verified["proposal_digest"],
            "validator_count": len(validators), "seed_count": len(seeds),
            "trust_source": "unanimous Genesis ceremony certificate",
            "runtime_started": False}


def create_node_join_request(private_key: Ed25519PrivateKey, manifest: Mapping[str, Any],
                             host: str, port: int, role: str = "observer",
                             issued_at: int | None = None) -> dict[str, Any]:
    if role != "observer":
        raise NetworkBootstrapError("public bootstrap join requests may request observer role only")
    if not isinstance(host, str) or not host or len(host) > 253:
        raise NetworkBootstrapError("join host is invalid")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise NetworkBootstrapError("join port is invalid")
    now = int(time.time()) if issued_at is None else issued_at
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise NetworkBootstrapError("join timestamp is invalid")
    body = {
        "protocol": "ocw-node-join-request", "protocol_version": "0.1.0",
        "network_id": manifest["network_id"], "genesis_hash": manifest["genesis_hash"],
        "bootstrap_manifest_hash": hashlib.sha256(rfc8785.dumps(dict(manifest))).hexdigest(),
        "node_id": node_id_for_key(private_key.public_key()),
        "public_key": _b64e(raw_public_key_bytes(private_key.public_key())),
        "host": host, "port": port, "requested_role": role,
        "issued_at": now, "nonce": _b64e(__import__("secrets").token_bytes(32)),
    }
    signature = private_key.sign(b"OCW-NODE-JOIN-REQUEST-v1\0" + rfc8785.dumps(body))
    return {**body, "signature": _b64e(signature)}


def verify_node_join_request(request: Mapping[str, Any], manifest: Mapping[str, Any],
                             now: int | None = None, max_age_seconds: int = 300) -> dict[str, Any]:
    fields = {"protocol", "protocol_version", "network_id", "genesis_hash",
              "bootstrap_manifest_hash", "node_id", "public_key", "host", "port",
              "requested_role", "issued_at", "nonce", "signature"}
    if not isinstance(request, Mapping) or set(request) != fields:
        raise NetworkBootstrapError("join request has missing or unknown fields")
    if request["protocol"] != "ocw-node-join-request" or request["protocol_version"] != "0.1.0":
        raise NetworkBootstrapError("unsupported join request protocol")
    expected_manifest_hash = hashlib.sha256(rfc8785.dumps(dict(manifest))).hexdigest()
    if (request["network_id"] != manifest.get("network_id")
            or request["genesis_hash"] != manifest.get("genesis_hash")
            or request["bootstrap_manifest_hash"] != expected_manifest_hash):
        raise NetworkBootstrapError("join request targets another network or bootstrap manifest")
    if request["requested_role"] != "observer":
        raise NetworkBootstrapError("automatic validator admission is not supported")
    if not isinstance(request["host"], str) or not request["host"] or len(request["host"]) > 253:
        raise NetworkBootstrapError("join host is invalid")
    port = request["port"]
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise NetworkBootstrapError("join port is invalid")
    issued = request["issued_at"]
    current = int(time.time()) if now is None else now
    if (isinstance(issued, bool) or not isinstance(issued, int)
            or issued > current + 30 or current - issued > max_age_seconds):
        raise NetworkBootstrapError("join request is expired or has an invalid timestamp")
    nonce = _b64d(request["nonce"], "join nonce")
    if len(nonce) != 32:
        raise NetworkBootstrapError("join nonce must contain 32 bytes")
    raw = _b64d(request["public_key"], "join public key")
    if len(raw) != 32:
        raise NetworkBootstrapError("join public key must contain 32 bytes")
    public = Ed25519PublicKey.from_public_bytes(raw)
    if request["node_id"] != node_id_for_key(public):
        raise NetworkBootstrapError("join node ID does not match its public key")
    body = {key: request[key] for key in fields if key != "signature"}
    try:
        signature = _b64d(request["signature"], "join signature")
        public.verify(signature, b"OCW-NODE-JOIN-REQUEST-v1\0" + rfc8785.dumps(body))
    except (InvalidSignature, ValueError) as exc:
        raise NetworkBootstrapError("join request signature is invalid") from exc
    return {"status": "signature_valid", "node_id": request["node_id"],
            "requested_role": "observer", "admitted": False,
            "note": "signature proves node-key control only; network admission requires a separate authorized process"}


def _write_new_json(path: str | Path, value: Mapping[str, Any]) -> None:
    import os
    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    encoded = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\\n").encode("utf-8")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            target.unlink()
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ocw-network-bootstrap")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build-manifest")
    build.add_argument("--genesis-certificate", required=True)
    build.add_argument("--seeds", required=True, help="JSON array of validator_id/host/port objects")
    build.add_argument("--output", required=True)
    verify = sub.add_parser("verify-manifest")
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--genesis-certificate", required=True)
    verify.add_argument("--expected-ceremony-digest", required=True)
    args = parser.parse_args(argv)
    try:
        certificate = strict_json_loads(Path(args.genesis_certificate).read_bytes())
        if args.command == "build-manifest":
            seeds = strict_json_loads(Path(args.seeds).read_bytes())
            manifest = build_bootstrap_manifest(certificate, seeds)
            _write_new_json(args.output, manifest)
            result = {"status": "written", "output": str(Path(args.output).resolve()),
                      "network_id": manifest["network_id"],
                      "genesis_hash": manifest["genesis_hash"],
                      "seed_count": len(manifest["seeds"]),
                      "runtime_started": False}
        else:
            manifest = strict_json_loads(Path(args.manifest).read_bytes())
            result = verify_bootstrap_manifest(manifest, certificate, args.expected_ceremony_digest)
    except Exception as exc:
        print("INVALID: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
