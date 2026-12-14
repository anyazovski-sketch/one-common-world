"""Local four-process BFT runtime using the repository's P2PNode and BFTStateMachine.

This is a laptop qualification harness, not a production node profile.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import hashlib
import os
import signal
import stat
import secrets
from datetime import datetime, timedelta, timezone
import sys
import time
from pathlib import Path
from typing import Any

import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .bft import BFTStateMachine
from .consensus import ValidatorSet
from .crypto import strict_json_loads
from .distributed_one_id import GuardianNode, SQLiteRegistry, _document_hash, sign_recovery_request, validate_recovery_request
from .one_id import create_one_id, recover_one_id
from .p2p import P2PNode, create_envelope, node_id_for_key, verify_envelope
from .genesis_ceremony import build_genesis_proposal, sign_genesis_proposal, finalize_genesis_ceremony, build_network_genesis_command
from .genesis_finalization import GenesisFinalizationStore
from .runtime_config import RuntimeConfigError, validate_cluster_config
from .web_api import serve_node_api


class MultiProcessRuntimeError(RuntimeError):
    """Unsafe cluster setup or runtime failure."""


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _load_manifest(path: str | Path) -> tuple[dict[str, Any], dict[str, Any], Path]:
    manifest_path = Path(path).resolve()
    try:
        document = strict_json_loads(manifest_path.read_text(encoding="utf-8"))
        summary = validate_cluster_config(document, manifest_path)
    except (OSError, ValueError) as exc:
        raise MultiProcessRuntimeError("invalid cluster manifest: " + str(exc)) from exc
    return document, summary, manifest_path.parent


def init_cluster(directory: str | Path, base_port: int = 18765) -> Path:
    """Create four distinct local test keys and a private manifest. Never overwrites."""
    if isinstance(base_port, bool) or not isinstance(base_port, int) or not 1 <= base_port <= 65532:
        raise MultiProcessRuntimeError("base_port must allow four consecutive TCP ports")
    root = Path(directory).resolve()
    if root.exists() and any(root.iterdir()):
        raise MultiProcessRuntimeError("target directory is not empty; refusing to overwrite keys or state")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    keys_dir = root / "keys"
    keys_dir.mkdir(mode=0o700, exist_ok=True)
    (root / "data").mkdir(mode=0o700, exist_ok=True)
    nodes = []
    private_keys: list[Ed25519PrivateKey] = []
    for index in range(4):
        private_key = Ed25519PrivateKey.generate()
        private_keys.append(private_key)
        node_id = node_id_for_key(private_key.public_key())
        key_path = keys_dir / ("validator-" + str(index) + ".pem")
        pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(pem)
            stream.flush()
            os.fsync(stream.fileno())
        nodes.append({
            "node_id": node_id,
            "validator_id": node_id,
            "public_key": _b64(_raw_public(private_key.public_key())),
            "private_key_file": "keys/" + key_path.name,
            "p2p_port": base_port + index,
            "state_dir": "validator-" + str(index),
            "bind_host": "127.0.0.1",
        })
    initial_validators = {
        item["validator_id"]: item["public_key"] for item in nodes
    }
    validator_entries = [
        {"validator_id": validator_id, "public_key": public_key}
        for validator_id, public_key in sorted(initial_validators.items())
    ]
    genesis = {
        "network_id": "ocw-local-" + str(int(time.time())),
        "genesis_epoch": 0,
        "validator_fault_tolerance": 1,
        "validator_set_hash": hashlib.sha256(rfc8785.dumps({
            "epoch": 0, "fault_tolerance": 1, "validators": validator_entries,
        })).hexdigest(),
        "ruleset_hash": hashlib.sha256(b"OCW-LOCAL-QUALIFICATION-RULESET-V1").hexdigest(),
        "original_creator_one_id": "oneid-local-creator-fixture",
    }
    proposal = build_genesis_proposal(genesis, initial_validators)
    approvals = [
        sign_genesis_proposal(proposal, item["validator_id"], private_key)
        for item, private_key in zip(nodes, private_keys)
    ]
    ceremony = finalize_genesis_ceremony(proposal, approvals)
    ceremony_path = root / "genesis-ceremony.json"
    with ceremony_path.open("x", encoding="utf-8") as stream:
        json.dump(ceremony, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    pin_path = root / "genesis-trust-pin.json"
    with pin_path.open("x", encoding="utf-8") as stream:
        json.dump({"proposal_digest": proposal["proposal_digest"]}, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())

    document = {
        "protocol": "ocw-portable-cluster",
        "protocol_version": "0.1.0",
        "network_id": genesis["network_id"],
        "data_root": "data",
        "nodes": nodes,
    }
    manifest = root / "cluster.json"
    fd = os.open(manifest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(document, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    return manifest


def _read_private_key(path: Path) -> Ed25519PrivateKey:
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise MultiProcessRuntimeError("private key permissions must be 0600 or stricter: " + str(path))
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise MultiProcessRuntimeError("cannot load local test private key: " + str(exc)) from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise MultiProcessRuntimeError("validator key must be Ed25519")
    return key


def _cluster_objects(document: dict[str, Any], root: Path):
    validators: dict[str, Ed25519PublicKey] = {}
    normalized = []
    for item in document["nodes"]:
        raw = base64.urlsafe_b64decode(item["public_key"] + "=" * ((4 - len(item["public_key"]) % 4) % 4))
        public = Ed25519PublicKey.from_public_bytes(raw)
        validators[item["validator_id"]] = public
        normalized.append((item, public))
    members = ValidatorSet(epoch=0, validators=validators, fault_tolerance=1)
    return members, normalized


async def run_validator(
    manifest: str | Path,
    validator_id: str,
    api_host: str | None = None,
    api_port: int | None = None,
    allowed_origins: set[str] | None = None,
    api_refresh_interval: float = 2.0,
) -> None:
    document, summary, root = _load_manifest(manifest)
    if api_port is not None:
        if api_host not in {"127.0.0.1", "::1"}:
            raise MultiProcessRuntimeError("local qualification API must bind to loopback")
        if isinstance(api_port, bool) or not isinstance(api_port, int) or not 1 <= api_port <= 65535:
            raise MultiProcessRuntimeError("API port must be between 1 and 65535")
        if (isinstance(api_refresh_interval, bool)
                or not isinstance(api_refresh_interval, (int, float))
                or api_refresh_interval < 1):
            raise MultiProcessRuntimeError("API refresh interval must be at least one second")
        if allowed_origins is not None and any(
                not isinstance(origin, str) or not origin.startswith(("http://", "https://"))
                or len(origin) > 512 for origin in allowed_origins):
            raise MultiProcessRuntimeError("browser origins must be explicit HTTP(S) origins")
    elif allowed_origins:
        raise MultiProcessRuntimeError("allowed origins require --api-port")
    members, normalized = _cluster_objects(document, root)
    selected = next((item for item, _ in normalized if item["validator_id"] == validator_id), None)
    if selected is None:
        raise MultiProcessRuntimeError("validator_id is not present in the manifest")
    private_key = _read_private_key((root / selected["private_key_file"]).resolve())
    if node_id_for_key(private_key.public_key()) != selected["node_id"]:
        raise MultiProcessRuntimeError("private key does not match manifest node_id")

    trusted_peers = {item["node_id"]: public for item, public in normalized}
    consensus_peers = {
        item["validator_id"]: (item["bind_host"], item["p2p_port"])
        for item, _ in normalized if item["validator_id"] != validator_id
    }
    state_root = (root / document["data_root"] / selected["state_dir"]).resolve()
    state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(state_root, 0o700)

    ceremony = strict_json_loads((root / "genesis-ceremony.json").read_text(encoding="utf-8"))
    pin = strict_json_loads((root / "genesis-trust-pin.json").read_text(encoding="utf-8"))
    genesis_store = GenesisFinalizationStore(
        state_root / "genesis-finalization.sqlite3", pin["proposal_digest"])

    bft = BFTStateMachine(
        validator_id=validator_id,
        private_key=private_key,
        members=members,
        database=state_root / "bft.sqlite3",
    )
    registry = SQLiteRegistry(state_root / "registry.sqlite3")
    node = P2PNode(
        private_key=private_key,
        trusted_peers=trusted_peers,
        registry=registry,
        state_db=state_root / "p2p.sqlite3",
        consensus_engine=bft,
        consensus_peers=consensus_peers,
        guardian=GuardianNode(validator_id, private_key, state_root / "guardian.sqlite3"),
        genesis_finalization_store=genesis_store,
    )
    address = await node.start(selected["bind_host"], selected["p2p_port"])
    # A returning validator first catches up from a pinned peer. Network absence is
    # tolerated during initial cluster formation; invalid certified history is not.
    sync_errors = []
    # Fresh validators have no committed local history and must not race peers
    # during simultaneous cluster startup. Only a previously initialized replica
    # performs automatic catch-up on rejoin.
    if (not node.genesis_finalization_store.is_finalized
            or node.certificate_store.next_missing_height() > 0):
        for peer_validator_id, (peer_host, peer_port) in consensus_peers.items():
            try:
                sync_result = await node.synchronize_one_id_from_peer(
                    peer_validator_id, peer_host, peer_port, limit=100)
                if sync_result["certificates_imported"]:
                    print(json.dumps({"event": "certified_history_synced", **sync_result}), flush=True)
                    break
            except (OSError, asyncio.TimeoutError) as exc:
                sync_errors.append(f"{peer_validator_id}: {exc}")
    print(json.dumps({
        "event": "validator_started",
        "network_id": document["network_id"],
        "validator_id": validator_id,
        "node_id": node.node_id,
        "address": [address[0], address[1]],
        "epoch": members.epoch,
        "quorum_size": members.quorum_size,
        "state_dir": str(state_root),
        "private_key_mode": "0600",
        "runtime": "local-qualification-only",
    }), flush=True)

    api_task = None
    if api_port is not None:
        api_task = asyncio.create_task(
            serve_node_api(
                node, api_host, api_port, allowed_origins,
                refresh_interval=api_refresh_interval,
            ),
            name="ocw-local-browser-api",
        )
        await asyncio.sleep(0)
        if api_task.done():
            await api_task
        print(json.dumps({
            "event": "browser_api_started",
            "validator_id": validator_id,
            "address": [api_host, api_port],
            "allowed_origins": sorted(allowed_origins or set()),
            "tls": False,
            "scope": "loopback-local-qualification-only",
        }), flush=True)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    try:
        await stop.wait()
    finally:
        if api_task is not None:
            api_task.cancel()
            try:
                await api_task
            except asyncio.CancelledError:
                pass
        await node.close()


async def _rpc(private_key: Ed25519PrivateKey, trusted: dict[str, Ed25519PublicKey],
               peer_id: str, host: str, port: int, message_type: str,
               payload: dict[str, Any], timeout: float = 10) -> dict[str, Any]:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    try:
        envelope = create_envelope(private_key, message_type, payload)
        raw = rfc8785.dumps(envelope)
        writer.write(len(raw).to_bytes(4, "big") + raw)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        size = int.from_bytes(header, "big")
        if not 0 < size <= 1_048_576:
            raise MultiProcessRuntimeError("peer returned an invalid P2P frame size")
        response = strict_json_loads(await asyncio.wait_for(reader.readexactly(size), timeout=timeout))
        verify_envelope(response, trusted)
        if response["sender"] != peer_id:
            raise MultiProcessRuntimeError("P2P response came from an unexpected peer")
        result = response["payload"]
        if result.get("ok") is not True or result.get("in_reply_to") != envelope["message_id"]:
            raise MultiProcessRuntimeError("peer rejected request: " + str(result.get("message", "invalid response")))
        return dict(result.get("result", {}))
    finally:
        writer.close()
        await writer.wait_closed()


async def propose_demo(manifest: str | Path, timeout: float = 15) -> dict[str, Any]:
    """Finalize the unanimous Genesis at height zero, then submit a demo identity."""
    document, _, root = _load_manifest(manifest)
    _, normalized = _cluster_objects(document, root)
    ordered = sorted((item for item, _ in normalized), key=lambda item: item["validator_id"])
    leader, client = ordered[0], ordered[-1]
    client_key = _read_private_key((root / client["private_key_file"]).resolve())
    trusted = {item["node_id"]: public for item, public in normalized}
    ceremony = strict_json_loads((root / "genesis-ceremony.json").read_text(encoding="utf-8"))
    pin = strict_json_loads((root / "genesis-trust-pin.json").read_text(encoding="utf-8"))
    genesis_command = build_network_genesis_command(ceremony)
    genesis_result = await _rpc(
        client_key, trusted, leader["node_id"], leader["bind_host"], leader["p2p_port"],
        "consensus.propose", {"height": 0, "value": genesis_command}, timeout=timeout,
    )
    deadline = time.monotonic() + timeout
    finalized: set[str] = set()
    last_errors: dict[str, str] = {}
    while time.monotonic() < deadline:
        finalized.clear()
        last_errors.clear()
        for item in ordered:
            try:
                status = await _rpc(
                    client_key, trusted, item["node_id"], item["bind_host"], item["p2p_port"],
                    "genesis.finalized.get", {}, timeout=min(timeout, 3),
                )
                record = status.get("finalized")
                if (isinstance(record, dict)
                        and record.get("ceremony_digest") == pin["proposal_digest"]
                        and record.get("command", {}).get("genesis_hash") == genesis_command["genesis_hash"]):
                    finalized.add(item["validator_id"])
                else:
                    last_errors[item["validator_id"]] = "Genesis is not durably applied"
            except Exception as exc:
                last_errors[item["validator_id"]] = str(exc)[:180]
        if len(finalized) == len(ordered):
            break
        await asyncio.sleep(0.1)
    if len(finalized) != len(ordered):
        raise MultiProcessRuntimeError(
            "Genesis BFT finalization did not reach every initial validator: "
            + json.dumps(last_errors, sort_keys=True)
        )
    identity = create_one_id(
        "human", client_key, [(item["validator_id"], public) for item, public in normalized],
        recovery_threshold=2,
        display_name="ONE COMMON WORLD local BFT runtime qualification",
    )
    command = {"operation": "identity.genesis", "document": identity}
    result = await _rpc(
        client_key, trusted, leader["node_id"], leader["bind_host"], leader["p2p_port"],
        "consensus.propose", {"height": 1, "value": command}, timeout=timeout,
    )
    return {
        "submitted": True, "leader": leader["validator_id"],
        "genesis_height": 0, "genesis_hash": genesis_command["genesis_hash"],
        "genesis_finalized_by": sorted(finalized), "genesis_rpc_result": genesis_result,
        "height": 1, "one_id": identity["one_id"], "document": identity,
        "rpc_result": result,
        "note": "Local qualification only; generated Genesis and identity are test fixtures.",
    }


async def propose_recovery_demo(
    manifest: str | Path, previous_document: dict[str, Any], timeout: float = 20
) -> dict[str, Any]:
    """Collect threshold approvals from distinct P2P guardian processes, then BFT-commit recovery."""
    document, _, root = _load_manifest(manifest)
    _, normalized = _cluster_objects(document, root)
    ordered = sorted((item for item, _ in normalized), key=lambda item: item["validator_id"])
    leader = ordered[0]
    requester = ordered[-1]
    requester_key = _read_private_key((root / requester["private_key_file"]).resolve())
    trusted = {item["node_id"]: public for item, public in normalized}
    new_controller = Ed25519PrivateKey.generate()
    issued = datetime.now(timezone.utc).replace(microsecond=0)
    issued_at = issued.isoformat().replace("+00:00", "Z")
    request_id = _b64(secrets.token_bytes(32))
    request = {
        "protocol": "ocw",
        "protocol_version": "0.1.0",
        "request_id": request_id,
        "one_id": previous_document["one_id"],
        "previous_revision": previous_document["revision"],
        "previous_document_hash": _document_hash(previous_document),
        "new_controller_public_key": _b64(_raw_public(new_controller.public_key())),
        "issued_at": issued_at,
        "expires_at": (issued + timedelta(seconds=3600)).isoformat().replace("+00:00", "Z"),
    }
    request = sign_recovery_request(request, new_controller)
    validate_recovery_request(request, now=issued)
    approvals = []
    guardian_nodes = [item for item in ordered if item["validator_id"] != requester["validator_id"]]
    guardian_errors = []
    for guardian in guardian_nodes:
        if len(approvals) >= previous_document["recovery"]["threshold"]:
            break
        try:
            response = await _rpc(
                requester_key, trusted, guardian["node_id"], guardian["bind_host"], guardian["p2p_port"],
                "recovery.request", {"previous_document": previous_document, "request": request},
                timeout=timeout,
            )
        except (OSError, asyncio.TimeoutError, MultiProcessRuntimeError) as exc:
            guardian_errors.append(f"{guardian['validator_id']}: {exc}")
            continue
        approval = response.get("approval")
        if not isinstance(approval, dict) or approval.get("guardian_id") != guardian["validator_id"]:
            guardian_errors.append(f"{guardian['validator_id']}: invalid approval response")
            continue
        if any(item.get("guardian_id") == approval["guardian_id"] for item in approvals):
            continue
        approvals.append(approval)
    if len(approvals) < previous_document["recovery"]["threshold"]:
        raise MultiProcessRuntimeError(
            "recovery threshold not met; unavailable/rejected guardians: " + "; ".join(guardian_errors)
        )
    candidate = recover_one_id(previous_document, new_controller, approvals, request_id, issued_at)
    command = {"operation": "identity.transition", "document": candidate, "request_id": request_id}
    result = await _rpc(
        requester_key, trusted, leader["node_id"], leader["bind_host"], leader["p2p_port"],
        "consensus.propose", {"height": 2, "value": command}, timeout=timeout,
    )
    return {
        "submitted": True,
        "leader": leader["validator_id"],
        "height": 1,
        "one_id": candidate["one_id"],
        "revision": candidate["revision"],
        "guardian_approvals": [item["guardian_id"] for item in approvals],
        "request_id": request_id,
        "rpc_result": result,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ocw-cluster", description="ONE COMMON WORLD local multi-process BFT qualification")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="generate four unique local test validator keys and manifest")
    init.add_argument("--directory", required=True)
    init.add_argument("--base-port", type=int, default=18765)
    run = sub.add_parser("run-validator", help="run one independent P2P/BFT validator process")
    run.add_argument("--manifest", required=True)
    run.add_argument("--validator-id", required=True)
    run.add_argument("--api-host", default="127.0.0.1")
    run.add_argument("--api-port", type=int)
    run.add_argument("--allow-origin", action="append", default=[])
    run.add_argument("--api-refresh-interval", type=float, default=2.0)
    demo = sub.add_parser("propose-demo", help="submit a signed test ONE ID genesis through BFT")
    demo.add_argument("--manifest", required=True)
    demo.add_argument("--timeout", type=float, default=15)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            path = init_cluster(args.directory, args.base_port)
            print(json.dumps({"created": True, "manifest": str(path), "keys": 4, "validators": 4}))
        elif args.command == "run-validator":
            asyncio.run(run_validator(
                args.manifest, args.validator_id,
                api_host=args.api_host if args.api_port is not None else None,
                api_port=args.api_port,
                allowed_origins=set(args.allow_origin),
                api_refresh_interval=args.api_refresh_interval,
            ))
        elif args.command == "propose-demo":
            print(json.dumps(asyncio.run(propose_demo(args.manifest, args.timeout)), indent=2))
        return 0
    except (MultiProcessRuntimeError, RuntimeConfigError, ValueError, OSError) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
