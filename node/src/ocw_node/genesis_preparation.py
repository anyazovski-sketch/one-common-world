"""Prepare a real Genesis proposal from a verified creator ONE ID and validator keys.

This command prepares public proposal material only. It never generates or reads
validator private keys and never claims that a Genesis ceremony has finalized.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .crypto import strict_json_loads
from .genesis_ceremony import build_genesis_proposal
from .one_id import verify_one_id


class GenesisPreparationError(ValueError):
    """Unsafe or malformed production Genesis preparation input."""


def prepare_genesis_proposal(
    identity_path: str | Path,
    validators_path: str | Path,
    network_id: str,
    ruleset_hash: str,
    fault_tolerance: int,
) -> dict[str, Any]:
    identity_file = Path(identity_path).expanduser().resolve()
    validators_file = Path(validators_path).expanduser().resolve()
    try:
        identity = strict_json_loads(identity_file.read_bytes())
        validator_config = strict_json_loads(validators_file.read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise GenesisPreparationError("cannot read strict identity/validator JSON: " + str(exc)) from exc

    if not isinstance(identity, dict) or not verify_one_id(identity):
        raise GenesisPreparationError("creator ONE ID document signature is invalid")
    if identity.get("participant_type") != "human":
        raise GenesisPreparationError("original creator identity must be a human ONE ID")
    if (not isinstance(network_id, str) or not network_id or not network_id.isascii()
            or len(network_id) > 128):
        raise GenesisPreparationError("network_id must be 1..128 ASCII characters")
    if (not isinstance(ruleset_hash, str) or len(ruleset_hash) != 64
            or any(ch not in "0123456789abcdef" for ch in ruleset_hash)):
        raise GenesisPreparationError("ruleset_hash must be lowercase SHA-256 hex")
    if type(fault_tolerance) is not int or fault_tolerance < 0:
        raise GenesisPreparationError("fault_tolerance must be a non-negative integer")
    if not isinstance(validator_config, dict) or set(validator_config) != {"validators"}:
        raise GenesisPreparationError("validator file must contain only a validators array")
    entries = validator_config["validators"]
    if not isinstance(entries, list) or len(entries) < 3 * fault_tolerance + 1:
        raise GenesisPreparationError("validator count must be at least 3f+1 for the selected fault tolerance")

    validators: dict[str, str] = {}
    public_keys: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"validator_id", "public_key"}:
            raise GenesisPreparationError("each validator must contain validator_id and public_key only")
        validator_id = entry["validator_id"]
        public_key = entry["public_key"]
        if not isinstance(validator_id, str) or not validator_id or not validator_id.isascii():
            raise GenesisPreparationError("validator_id must be non-empty ASCII")
        if validator_id in validators:
            raise GenesisPreparationError("duplicate validator_id")
        if not isinstance(public_key, str):
            raise GenesisPreparationError("validator public key must be base64url text")
        validators[validator_id] = public_key
        public_keys.add(public_key)
    if len(public_keys) != len(validators):
        raise GenesisPreparationError("validator public keys must be unique")

    validator_statement = {
        "epoch": 0,
        "fault_tolerance": fault_tolerance,
        "validators": [
            {"validator_id": validator_id, "public_key": public_key}
            for validator_id, public_key in sorted(validators.items())
        ],
    }
    validator_set_hash = hashlib.sha256(
        __import__("rfc8785").dumps(validator_statement)
    ).hexdigest()
    genesis = {
        "network_id": network_id,
        "genesis_epoch": 0,
        "validator_fault_tolerance": fault_tolerance,
        "validator_set_hash": validator_set_hash,
        "ruleset_hash": ruleset_hash,
        "original_creator_one_id": identity["one_id"],
    }
    try:
        proposal = build_genesis_proposal(genesis, validators)
    except (ValueError, KeyError, TypeError) as exc:
        raise GenesisPreparationError("Genesis proposal validation failed: " + str(exc)) from exc
    proposal["preparation_status"] = "unsigned_proposal"
    proposal["warning"] = (
        "Not a Genesis Ceremony certificate and not BFT-finalized. Every initial validator "
        "must independently review and sign the exact proposal."
    )
    return proposal


def write_proposal(directory: str | Path, proposal: dict[str, Any]) -> Path:
    root = Path(directory).expanduser().resolve()
    if root.exists():
        if not root.is_dir() or any(root.iterdir()):
            raise GenesisPreparationError("output directory must be new or empty; refusing to overwrite")
    else:
        root.mkdir(parents=True, mode=0o700)
    os.chmod(root, 0o700)
    path = root / "genesis-proposal.json"
    payload = (json.dumps(proposal, ensure_ascii=False, sort_keys=True, indent=2) + "\\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    return path


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare unsigned OCW Genesis proposal")
    parser.add_argument("prepare", choices=["prepare"])
    parser.add_argument("--identity", required=True, help="path to verified public one-id.json")
    parser.add_argument("--validators", required=True, help="JSON file with initial validator IDs and public keys")
    parser.add_argument("--network-id", required=True)
    parser.add_argument("--ruleset-hash", required=True)
    parser.add_argument("--fault-tolerance", type=int, required=True)
    parser.add_argument("--output", required=True, help="new empty output directory")
    args = parser.parse_args()
    proposal = prepare_genesis_proposal(
        args.identity, args.validators, args.network_id,
        args.ruleset_hash, args.fault_tolerance,
    )
    path = write_proposal(args.output, proposal)
    print(json.dumps({
        "status": "unsigned_proposal_prepared",
        "path": str(path),
        "network_id": proposal["genesis"]["network_id"],
        "creator_one_id": proposal["genesis"]["original_creator_one_id"],
        "genesis_hash": proposal["genesis_hash"],
        "ceremony_digest": proposal["proposal_digest"],
        "validator_count": len(proposal["initial_validators"]),
        "next_step": "Independent review and unanimous offline signatures from every initial validator.",
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
