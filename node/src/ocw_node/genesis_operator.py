"""Local tools for independent initial-validator Genesis operators."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import stat
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import strict_json_loads
from .genesis_ceremony import (
    GenesisCeremonyError,
    build_genesis_proposal,
    finalize_genesis_ceremony,
    sign_genesis_proposal,
    verify_genesis_ceremony_certificate,
)
from .genesis_trust import canonical_genesis_bytes
from .one_id import decrypt_private_key, encrypt_private_key


class GenesisOperatorError(ValueError):
    """Unsafe local validator key or Genesis ceremony operation."""


def _write_new(path: Path, payload: bytes, mode: int = 0o600) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise
    if mode == 0o600 and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise GenesisOperatorError("private file permissions are broader than 0600")


def _reject_git_worktree(path: Path) -> None:
    candidate = path if path.exists() else path.parent
    for parent in (candidate, *candidate.parents):
        if (parent / ".git").exists():
            raise GenesisOperatorError("validator key vault must be outside every Git working tree")


def _read_json(path: str | Path) -> dict[str, Any]:
    try:
        value = strict_json_loads(Path(path).expanduser().read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise GenesisOperatorError("cannot read JSON artifact: " + str(exc)) from exc
    if not isinstance(value, dict):
        raise GenesisOperatorError("JSON artifact must be an object")
    return value


def _write_json_new(path: Path, value: dict[str, Any]) -> None:
    _write_new(path, (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"))


def create_validator_key_vault(
    directory: str | Path, validator_id: str, passphrase: str
) -> dict[str, str]:
    if not isinstance(validator_id, str) or not validator_id or not validator_id.isascii():
        raise GenesisOperatorError("validator_id must be non-empty ASCII")
    if len(validator_id) > 64 or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_." for ch in validator_id):
        raise GenesisOperatorError("validator_id contains unsupported characters")
    if not isinstance(passphrase, str) or len(passphrase) < 14:
        raise GenesisOperatorError("passphrase must contain at least 14 characters")

    root = Path(directory).expanduser().resolve()
    _reject_git_worktree(root)
    if root.exists():
        if not root.is_dir() or any(root.iterdir()):
            raise GenesisOperatorError("destination must be a new or empty directory; refusing to overwrite")
    else:
        root.mkdir(parents=True, mode=0o700)
    os.chmod(root, 0o700)

    private_key = Ed25519PrivateKey.generate()
    raw_public = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    import base64
    public_text = base64.urlsafe_b64encode(raw_public).rstrip(b"=").decode("ascii")
    encrypted = encrypt_private_key(private_key, passphrase.encode("utf-8"))
    try:
        _write_new(root / "validator.pk8.pem.enc", encrypted)
        public = {"validator_id": validator_id, "public_key": public_text, "algorithm": "Ed25519"}
        _write_json_new(root / "validator-public.json", public)
    except Exception:
        for name in ("validator.pk8.pem.enc", "validator-public.json"):
            try:
                (root / name).unlink()
            except OSError:
                pass
        raise
    return {"validator_id": validator_id, "public_key": public_text, "directory": str(root)}


def sign_proposal_file(
    proposal_path: str | Path,
    key_path: str | Path,
    validator_id: str,
    passphrase: str,
    output_path: str | Path,
) -> dict[str, str]:
    proposal = _read_json(proposal_path)
    # Rebuild from its declared fields, rather than trusting supplied digest/structure.
    required = {"protocol", "protocol_version", "genesis", "genesis_hash", "initial_validators", "proposal_digest"}
    if set(proposal) != required:
        raise GenesisOperatorError("proposal has missing or unknown fields")
    rebuilt = build_genesis_proposal(proposal["genesis"], proposal["initial_validators"])
    if rebuilt != proposal:
        raise GenesisOperatorError("proposal is not canonical or its digest/hash is invalid")
    if validator_id not in rebuilt["initial_validators"]:
        raise GenesisOperatorError("this validator is not in the initial validator set")
    try:
        private_key = decrypt_private_key(
            Path(key_path).expanduser().read_bytes(), passphrase.encode("utf-8")
        )
        approval = sign_genesis_proposal(rebuilt, validator_id, private_key)
    except (OSError, ValueError) as exc:
        raise GenesisOperatorError("could not sign proposal: " + str(exc)) from exc

    output = Path(output_path).expanduser().resolve()
    _write_json_new(output, {
        "protocol": "ocw-genesis-approval",
        "protocol_version": "1",
        "proposal_digest": rebuilt["proposal_digest"],
        **approval,
    })
    return {
        "validator_id": validator_id,
        "proposal_digest": rebuilt["proposal_digest"],
        "approval_file": str(output),
    }


def assemble_certificate(
    proposal_path: str | Path,
    approval_paths: list[str | Path],
    output_path: str | Path,
) -> dict[str, Any]:
    proposal = _read_json(proposal_path)
    rebuilt = build_genesis_proposal(proposal["genesis"], proposal["initial_validators"])
    if rebuilt != proposal:
        raise GenesisOperatorError("proposal is not canonical or its digest/hash is invalid")
    approvals = []
    for path in approval_paths:
        item = _read_json(path)
        if set(item) != {"protocol", "protocol_version", "proposal_digest", "validator_id", "signature"}:
            raise GenesisOperatorError("approval artifact has missing or unknown fields")
        if item["protocol"] != "ocw-genesis-approval" or item["protocol_version"] != "1":
            raise GenesisOperatorError("unsupported approval artifact")
        if item["proposal_digest"] != rebuilt["proposal_digest"]:
            raise GenesisOperatorError("approval is for a different Genesis proposal")
        approvals.append({"validator_id": item["validator_id"], "signature": item["signature"]})
    try:
        certificate = finalize_genesis_ceremony(rebuilt, approvals)
    except GenesisCeremonyError as exc:
        raise GenesisOperatorError(str(exc)) from exc
    _write_json_new(Path(output_path).expanduser().resolve(), certificate)
    return {
        "status": "unanimous_certificate_created",
        "network_id": certificate["genesis"]["network_id"],
        "genesis_hash": certificate["genesis_hash"],
        "proposal_digest": certificate["proposal_digest"],
        "validator_count": len(certificate["initial_validators"]),
        "approval_count": len(certificate["approvals"]),
        "certificate_file": str(Path(output_path).expanduser().resolve()),
    }


def verify_certificate_file(
    certificate_path: str | Path, expected_digest: str | None = None
) -> dict[str, Any]:
    certificate = _read_json(certificate_path)
    try:
        return verify_genesis_ceremony_certificate(certificate, expected_digest)
    except GenesisCeremonyError as exc:
        raise GenesisOperatorError(str(exc)) from exc


def main() -> None:
    parser = argparse.ArgumentParser(description="Independent OCW Genesis validator ceremony tools")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="create one validator's local encrypted key vault")
    keygen.add_argument("--validator-id", required=True)
    keygen.add_argument("--directory", required=True)

    sign = sub.add_parser("sign", help="sign the exact Genesis proposal locally")
    sign.add_argument("--proposal", required=True)
    sign.add_argument("--validator-id", required=True)
    sign.add_argument("--key", required=True)
    sign.add_argument("--output", required=True)

    assemble = sub.add_parser("assemble", help="assemble a unanimous certificate from approval files")
    assemble.add_argument("--proposal", required=True)
    assemble.add_argument("--approval", action="append", required=True)
    assemble.add_argument("--output", required=True)

    verify = sub.add_parser("verify", help="verify unanimous certificate and optional local digest pin")
    verify.add_argument("--certificate", required=True)
    verify.add_argument("--expected-digest", required=False)

    args = parser.parse_args()
    if args.command == "keygen":
        password = getpass.getpass("Validator key encryption passphrase (minimum 14 characters): ")
        confirmation = getpass.getpass("Confirm passphrase: ")
        if password != confirmation:
            raise SystemExit("Passphrases do not match")
        result = create_validator_key_vault(args.directory, args.validator_id, password)
    elif args.command == "sign":
        password = getpass.getpass("Validator key encryption passphrase: ")
        result = sign_proposal_file(args.proposal, args.key, args.validator_id, password, args.output)
    elif args.command == "assemble":
        result = assemble_certificate(args.proposal, args.approval, args.output)
    else:
        result = verify_certificate_file(args.certificate, args.expected_digest)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
