"""Fail-closed public validator launcher.

Loads operator-pinned Genesis trust, unanimous validator ceremony, mTLS material,
validator identity and persistent SQLite state before opening the P2P listener.
This is a minimal public BFT/P2P runtime; it intentionally remains quarantined
until the repository's full Unified Node Bootstrap has completed.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import signal
import stat
import ssl
import sys
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
import rfc8785

from .bft import BFTStateMachine
from .consensus import ValidatorSet
from .crypto import strict_json_loads
from .distributed_one_id import GuardianNode, SQLiteRegistry
from .epoch_transition import validator_set_hash
from .genesis_ceremony import verify_genesis_ceremony_certificate
from .genesis_finalization import GenesisFinalizationStore
from .genesis_trust import verify_genesis_trust
from .p2p import (MAX_FRAME_BYTES, P2PNode, create_envelope, node_id_for_key,
                  verify_envelope)


class PublicRuntimeError(ValueError):
    """Invalid or unsafe public validator runtime configuration."""


def _b64_public(value: Any, label: str) -> Ed25519PublicKey:
    if not isinstance(value, str) or not value.isascii():
        raise PublicRuntimeError(label + " must be canonical unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise PublicRuntimeError(label + " is malformed") from exc
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != value:
        raise PublicRuntimeError(label + " must encode exactly 32 canonical bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def _absolute_file(base: Path, value: Any, label: str, *, private: bool = False) -> Path:
    if not isinstance(value, str) or not value:
        raise PublicRuntimeError(label + " path is required")
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base / path
    path = path.resolve(strict=True)
    if not path.is_file():
        raise PublicRuntimeError(label + " must be a regular file")
    if private:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise PublicRuntimeError(label + " must have owner-only permissions (0600 or stricter)")
    return path


def validate_public_config(document: Any, config_path: str | Path) -> dict[str, Any]:
    required = {
        "protocol", "protocol_version", "operator_id", "network_id", "validator_id",
        "node_id", "validator_public_key",
        "listen_host", "listen_port", "private_key_file", "tls_certificate_file",
        "tls_private_key_file", "tls_ca_file", "genesis_trust_file",
        "genesis_trust_authority_public_key", "genesis_ceremony_file",
        "expected_ceremony_digest", "state_dir", "peers",
    }
    if not isinstance(document, Mapping) or set(document) != required:
        raise PublicRuntimeError("public runtime config has missing or unknown fields")
    if document["protocol"] != "ocw-public-validator-runtime" or document["protocol_version"] != "0.1.0":
        raise PublicRuntimeError("unsupported public runtime configuration version")
    for field in ("operator_id", "network_id", "validator_id"):
        value = document[field]
        if not isinstance(value, str) or not value or not value.isascii() or len(value) > 128:
            raise PublicRuntimeError(field + " must be non-empty ASCII of at most 128 characters")
    host, port = document["listen_host"], document["listen_port"]
    if not isinstance(host, str) or not host or host in {"0.0.0.0", "::", "localhost", "127.0.0.1", "::1"}:
        raise PublicRuntimeError("public validator listen_host must be a public DNS name or address")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise PublicRuntimeError("listen_port must be between 1 and 65535")
    digest = document["expected_ceremony_digest"]
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise PublicRuntimeError("expected_ceremony_digest must be a lowercase SHA-256 digest")

    base = Path(config_path).expanduser().resolve().parent
    paths = {
        "private_key_file": _absolute_file(base, document["private_key_file"], "validator private key", private=True),
        "tls_certificate_file": _absolute_file(base, document["tls_certificate_file"], "TLS certificate"),
        "tls_private_key_file": _absolute_file(base, document["tls_private_key_file"], "TLS private key", private=True),
        "tls_ca_file": _absolute_file(base, document["tls_ca_file"], "TLS CA certificate"),
        "genesis_trust_file": _absolute_file(base, document["genesis_trust_file"], "Genesis trust manifest"),
        "genesis_ceremony_file": _absolute_file(base, document["genesis_ceremony_file"], "Genesis ceremony certificate"),
    }
    state_value = document["state_dir"]
    if not isinstance(state_value, str) or not Path(state_value).expanduser().is_absolute():
        raise PublicRuntimeError("state_dir must be an absolute path on persistent storage")
    state_dir = Path(state_value).expanduser().resolve()
    if state_dir == Path("/") or state_dir == base or base in state_dir.parents:
        raise PublicRuntimeError("state_dir must be a dedicated persistent directory outside the source tree")
    if state_dir.exists() and not state_dir.is_dir():
        raise PublicRuntimeError("state_dir must be a directory")
    if state_dir.exists() and stat.S_IMODE(state_dir.stat().st_mode) & 0o077:
        raise PublicRuntimeError("state_dir must have owner-only permissions (0700 or stricter)")

    peers = document["peers"]
    if not isinstance(peers, list) or not 1 <= len(peers) <= 31:
        raise PublicRuntimeError("peers must contain between 1 and 31 pinned validators")
    normalized, ids, ops, endpoints, keys = [], set(), set(), set(), set()
    for index, peer in enumerate(peers):
        if not isinstance(peer, Mapping) or set(peer) != {
            "operator_id", "validator_id", "host", "port", "public_key"
        }:
            raise PublicRuntimeError(f"peers[{index}] has missing or unknown fields")
        op, vid, peer_host = peer["operator_id"], peer["validator_id"], peer["host"]
        if not all(isinstance(x, str) and x and x.isascii() for x in (op, vid, peer_host)):
            raise PublicRuntimeError(f"peers[{index}] identity and host fields must be non-empty ASCII")
        if op == document["operator_id"] or vid == document["validator_id"]:
            raise PublicRuntimeError("peer list must not contain this operator or validator")
        peer_port = peer["port"]
        if isinstance(peer_port, bool) or not isinstance(peer_port, int) or not 1 <= peer_port <= 65535:
            raise PublicRuntimeError(f"peers[{index}].port is invalid")
        key = _b64_public(peer["public_key"], f"peers[{index}].public_key")
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        endpoint = (peer_host, peer_port)
        if op in ops or vid in ids or endpoint in endpoints or raw in keys or endpoint == (host, port):
            raise PublicRuntimeError("validator IDs, operators, keys and peer endpoints must be unique")
        ops.add(op); ids.add(vid); endpoints.add(endpoint); keys.add(raw)
        normalized.append({"operator_id": op, "validator_id": vid, "host": peer_host,
                           "port": peer_port, "public_key": key})
    if len(normalized) < 3:
        raise PublicRuntimeError("public validator profile requires at least three separately pinned peers")
    return {"operator_id": document["operator_id"], "network_id": document["network_id"],
            "validator_id": document["validator_id"], "listen_host": host, "listen_port": port,
            "paths": paths, "state_dir": state_dir, "peers": normalized,
            "expected_ceremony_digest": digest}


def load_public_config(path: str | Path) -> tuple[dict[str, Any], dict[str, Any]]:
    config_path = Path(path).expanduser().resolve(strict=True)
    try:
        document = strict_json_loads(config_path.read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise PublicRuntimeError("cannot read strict public runtime JSON: " + str(exc)) from exc
    return document, validate_public_config(document, config_path)


def _load_validator_key(path: Path) -> Ed25519PrivateKey:
    try:
        password = os.environ.get("OCW_VALIDATOR_KEY_PASSPHRASE")
        key = serialization.load_pem_private_key(
            path.read_bytes(), password=password.encode("utf-8") if password else None)
    except (OSError, ValueError, TypeError) as exc:
        raise PublicRuntimeError("cannot decrypt/load validator Ed25519 key; set OCW_VALIDATOR_KEY_PASSPHRASE if encrypted") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise PublicRuntimeError("validator private key must be Ed25519")
    return key


def _tls_contexts(paths: Mapping[str, Path]) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    server = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server.minimum_version = ssl.TLSVersion.TLSv1_2
    server.verify_mode = ssl.CERT_REQUIRED
    server.load_cert_chain(str(paths["tls_certificate_file"]), str(paths["tls_private_key_file"]))
    server.load_verify_locations(cafile=str(paths["tls_ca_file"]))
    client = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(paths["tls_ca_file"]))
    client.minimum_version = ssl.TLSVersion.TLSv1_2
    client.check_hostname = True
    client.load_cert_chain(str(paths["tls_certificate_file"]), str(paths["tls_private_key_file"]))
    return server, client


def prepare_public_node(document: Mapping[str, Any], config: Mapping[str, Any]):
    """Verify all trust/configuration inputs and construct a quarantined BFT/P2P node."""
    paths, state_dir = config["paths"], config["state_dir"]
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(state_dir, 0o700)
    if stat.S_IMODE(state_dir.stat().st_mode) & 0o077:
        raise PublicRuntimeError("persistent state directory permissions must be 0700")
    try:
        trust_manifest = strict_json_loads(paths["genesis_trust_file"].read_bytes())
        ceremony = strict_json_loads(paths["genesis_ceremony_file"].read_bytes())
        verified_trust = verify_genesis_trust(
            trust_manifest, document["genesis_trust_authority_public_key"])
        verified_ceremony = verify_genesis_ceremony_certificate(
            ceremony, config["expected_ceremony_digest"])
    except Exception as exc:
        raise PublicRuntimeError("Genesis trust/ceremony verification failed: " + str(exc)) from exc
    genesis = trust_manifest["genesis"]
    if (verified_trust.network_id != config["network_id"]
            or verified_ceremony["network_id"] != config["network_id"]
            or verified_trust.genesis_hash != "sha256:" + ceremony["genesis_hash"]
            or genesis["validator_set_hash"] != validator_set_hash(
                ValidatorSet(epoch=0, validators={
                    item["validator_id"]: _b64_public(item["public_key"], "validator public key")
                    for item in ([{"validator_id": config["validator_id"],
                                   "public_key": document.get("validator_public_key", "")}]
                                 + [{"validator_id": p["validator_id"],
                                     "public_key": p["public_key"].public_bytes(
                                         serialization.Encoding.Raw, serialization.PublicFormat.Raw
                                     )} for p in config["peers"]])
                }, fault_tolerance=genesis["validator_fault_tolerance"]))):
        raise PublicRuntimeError("signed Genesis manifest does not match configured network, ceremony or validator set")
    # Ensure trust-manifest Genesis fields exactly match the unanimously approved ceremony.
    if genesis != ceremony["genesis"]:
        raise PublicRuntimeError("signed Genesis trust manifest and validator ceremony contain different Genesis objects")

    private_key = _load_validator_key(paths["private_key_file"])
    local_public = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    expected_local = document.get("validator_public_key")
    if not isinstance(expected_local, str) or _b64_public(expected_local, "validator_public_key").public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw) != local_public:
        raise PublicRuntimeError("validator private key does not match validator_public_key in config")
    from .p2p import node_id_for_key
    node_id = node_id_for_key(private_key.public_key())
    validators = {config["validator_id"]: private_key.public_key()}
    trusted_peers = {}
    consensus_peers = {}
    for peer in config["peers"]:
        validators[peer["validator_id"]] = peer["public_key"]
        peer_node_id = node_id_for_key(peer["public_key"])
        trusted_peers[peer_node_id] = peer["public_key"]
        consensus_peers[peer["validator_id"]] = (peer["host"], peer["port"])
    if node_id != document.get("node_id"):
        raise PublicRuntimeError("configured node_id does not match validator private key")
    ceremony_validators = ceremony["initial_validators"]
    expected_validators = {
        name: base64.urlsafe_b64encode(key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).rstrip(b"=").decode("ascii")
        for name, key in validators.items()
    }
    if ceremony_validators != expected_validators:
        raise PublicRuntimeError("pinned peer keys do not exactly match unanimous Genesis validator roster")

    members = ValidatorSet(epoch=0, validators=validators,
                           fault_tolerance=genesis["validator_fault_tolerance"])
    bft_db = state_dir / "bft.sqlite3"
    state_db = state_dir / "p2p.sqlite3"
    registry = SQLiteRegistry(state_dir / "registry.sqlite3")
    genesis_store = GenesisFinalizationStore(
        state_dir / "genesis-finalization.sqlite3", config["expected_ceremony_digest"])
    server_tls, client_tls = _tls_contexts(paths)
    bft = BFTStateMachine(config["validator_id"], private_key, members, database=bft_db)
    node = P2PNode(
        private_key=private_key, trusted_peers=trusted_peers, registry=registry,
        state_db=state_db, server_ssl_context=server_tls, client_ssl_context=client_tls,
        consensus_engine=bft, consensus_peers=consensus_peers,
        guardian=GuardianNode(config["validator_id"], private_key, state_dir / "guardian.sqlite3"),
        genesis_finalization_store=genesis_store, require_bootstrap=True,
    )
    # Permit BFT traffic only for the pinned height-zero Genesis ceremony.
    # Immediately after Genesis finalizes, the normal Unified Bootstrap gate
    # becomes mandatory for every subsequent consensus operation.
    def genesis_or_unified_bootstrap_gate():
        if genesis_store.is_finalized:
            node._require_bootstrap_ready()
    bft.admission_gate = genesis_or_unified_bootstrap_gate
    return node, {"node_id": node_id, "genesis_hash": verified_trust.genesis_hash,
                  "trust_manifest_digest": verified_trust.manifest_digest,
                  "ceremony_digest": verified_ceremony["proposal_digest"],
                  "validator_count": len(validators), "quarantined": True,
                  "state_dir": str(state_dir)}


async def probe_public_peer(config: Mapping[str, Any], validator_id: str,
                            timeout: float = 10.0) -> dict[str, Any]:
    """Perform a mutual-TLS and pinned Ed25519 P2P ping to one configured peer."""
    if not isinstance(validator_id, str) or not validator_id:
        raise PublicRuntimeError("probe peer validator_id is required")
    peer = next((item for item in config["peers"]
                 if item["validator_id"] == validator_id), None)
    if peer is None:
        raise PublicRuntimeError("probe target is not present in the pinned peer list")
    private_key = _load_validator_key(config["paths"]["private_key_file"])
    _server_tls, client_tls = _tls_contexts(config["paths"])
    trusted = {
        node_id_for_key(item["public_key"]): item["public_key"]
        for item in config["peers"]
    }
    expected_node_id = node_id_for_key(peer["public_key"])
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(peer["host"], peer["port"], ssl=client_tls,
                                server_hostname=peer["host"]),
        timeout=timeout,
    )
    try:
        envelope = create_envelope(private_key, "ping", {})
        frame = rfc8785.dumps(envelope)
        if not 0 < len(frame) <= MAX_FRAME_BYTES:
            raise PublicRuntimeError("probe request exceeds the P2P frame limit")
        writer.write(len(frame).to_bytes(4, "big") + frame)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        size = int.from_bytes(header, "big")
        if not 0 < size <= MAX_FRAME_BYTES:
            raise PublicRuntimeError("peer returned an invalid P2P frame size")
        response = strict_json_loads(
            await asyncio.wait_for(reader.readexactly(size), timeout=timeout))
        verify_envelope(response, trusted)
        if response["sender"] != expected_node_id:
            raise PublicRuntimeError("TLS peer responded with an unexpected pinned P2P identity")
        payload = response["payload"]
        result = payload.get("result") if isinstance(payload, Mapping) else None
        if (payload.get("ok") is not True
                or payload.get("in_reply_to") != envelope["message_id"]
                or not isinstance(result, Mapping)
                or result.get("node_id") != expected_node_id
                or result.get("protocol_version") != "0.1.0"):
            raise PublicRuntimeError("peer returned an invalid P2P ping response")
        return {
            "status": "peer_reachable",
            "validator_id": validator_id,
            "node_id": expected_node_id,
            "host": peer["host"],
            "port": peer["port"],
            "tls": "mutual_tls_verified",
            "p2p_identity": "ed25519_signature_verified",
        }
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def run_public_validator(config_path: str | Path) -> None:
    document, config = load_public_config(config_path)
    node, report = prepare_public_node(document, config)
    address = await node.start(config["listen_host"], config["listen_port"])
    print(json.dumps({"event": "ocw_public_validator_started", **report,
                      "listen": [address[0], address[1]],
                      "tls": "mutual_tls_1_2_or_higher",
                      "application_admission": "quarantined_until_unified_bootstrap"}, sort_keys=True), flush=True)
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
        await node.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ocw-public-node", description="Run one Genesis-pinned OCW public validator")
    parser.add_argument("--config", required=True, help="operator-owned public validator JSON config")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check-only", action="store_true", help="verify Genesis, TLS, key and persistent storage without opening sockets")
    mode.add_argument("--probe-peer", metavar="VALIDATOR_ID", help="perform mutual-TLS and pinned P2P ping to one configured peer")
    args = parser.parse_args(argv)
    try:
        document, config = load_public_config(args.config)
        if args.probe_peer:
            result = asyncio.run(probe_public_peer(config, args.probe_peer))
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.check_only:
            _node, report = prepare_public_node(document, config)
            print(json.dumps({"status": "preflight_valid", **report}, indent=2, sort_keys=True))
            return 0
        asyncio.run(run_public_validator(args.config))
        return 0
    except (PublicRuntimeError, OSError, ValueError, ssl.SSLError) as exc:
        print("NOT STARTED: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
