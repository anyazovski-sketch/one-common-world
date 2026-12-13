"""Safe local provisioning for a human ONE ID creator identity.

Private keys are encrypted before being written and are never emitted to stdout.
This is a local provisioning tool, not a distributed registry or production HSM.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import stat
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .one_id import create_one_id, encrypt_private_key, verify_one_id


class ProvisioningError(ValueError):
    """Unsafe identity provisioning request or filesystem state."""


def _reject_git_worktree(path: Path) -> None:
    candidate = path if path.exists() else path.parent
    for parent in (candidate, *candidate.parents):
        if (parent / ".git").exists():
            raise ProvisioningError("identity vault must be outside every Git working tree")


def _write_new_private(path: Path, payload: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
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
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ProvisioningError("private file permissions are broader than 0600")


def _write_new_public(path: Path, payload: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def provision_human_one_id(
    directory: str | Path,
    display_name: str,
    password_provider: Callable[[str], str],
    guardian_count: int = 3,
    recovery_threshold: int = 2,
) -> dict:
    """Create a human ONE ID and separately encrypted controller/guardian keys."""
    if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 128:
        raise ProvisioningError("display_name must contain 1..128 characters")
    if (isinstance(guardian_count, bool) or not isinstance(guardian_count, int)
            or not 2 <= guardian_count <= 7):
        raise ProvisioningError("guardian_count must be between 2 and 7")
    if (isinstance(recovery_threshold, bool) or not isinstance(recovery_threshold, int)
            or not 2 <= recovery_threshold <= guardian_count):
        raise ProvisioningError("recovery_threshold must be between 2 and guardian_count")

    root = Path(directory).expanduser().resolve()
    _reject_git_worktree(root)
    if root.exists():
        if not root.is_dir() or any(root.iterdir()):
            raise ProvisioningError("destination must be a new or empty directory; refusing to overwrite")
    else:
        root.mkdir(parents=True, mode=0o700)
    os.chmod(root, 0o700)
    keys_dir = root / "encrypted-keys"
    keys_dir.mkdir(mode=0o700)
    os.chmod(keys_dir, 0o700)

    controller = Ed25519PrivateKey.generate()
    guardians: list[tuple[str, Ed25519PrivateKey]] = []
    for index in range(guardian_count):
        guardians.append((f"guardian-{index + 1}", Ed25519PrivateKey.generate()))

    document = create_one_id(
        "human",
        controller,
        [(guardian_id, key.public_key()) for guardian_id, key in guardians],
        recovery_threshold=recovery_threshold,
        display_name=display_name.strip(),
    )
    if not verify_one_id(document):
        raise ProvisioningError("new ONE ID document did not pass self-verification")

    # Collect and validate all passphrases before writing any key material.
    key_items = [("controller", controller)] + guardians
    encrypted_items: list[tuple[str, bytes]] = []
    for label, key in key_items:
        password = password_provider(label)
        if not isinstance(password, str) or len(password) < 14:
            raise ProvisioningError(f"{label}: encryption passphrase must be at least 14 characters")
        confirmation = password_provider(label + " confirmation")
        if password != confirmation:
            raise ProvisioningError(f"{label}: passphrases do not match")
        encrypted_items.append((label, encrypt_private_key(key, password.encode("utf-8"))))

    written: list[Path] = []
    try:
        for label, encrypted in encrypted_items:
            path = keys_dir / (label + ".pk8.pem.enc")
            _write_new_private(path, encrypted)
            written.append(path)

        public_document = root / "one-id.json"
        _write_new_public(public_document, (json.dumps(
            document, ensure_ascii=False, sort_keys=True, indent=2
        ) + "\n").encode("utf-8"))
        written.append(public_document)

        manifest = {
            "format": "ocw-local-identity-vault",
            "version": 1,
            "one_id": document["one_id"],
            "participant_type": "human",
            "document_file": "one-id.json",
            "controller_encrypted_key": "encrypted-keys/controller.pk8.pem.enc",
            "recovery": {
                "threshold": recovery_threshold,
                "guardians": [
                    {
                        "guardian_id": guardian_id,
                        "encrypted_key_file": f"encrypted-keys/{guardian_id}.pk8.pem.enc",
                        "public_key": next(
                            item["public_key"] for item in document["recovery"]["guardians"]
                            if item["guardian_id"] == guardian_id
                        ),
                    }
                    for guardian_id, _ in guardians
                ],
            },
            "security_notice": (
                "Encrypted keys are local custody artifacts. Distribute guardian key files "
                "and their passphrases to independent trusted custodians before relying on recovery."
            ),
        }
        manifest_path = root / "identity-vault.json"
        _write_new_public(manifest_path, (json.dumps(
            manifest, ensure_ascii=False, sort_keys=True, indent=2
        ) + "\n").encode("utf-8"))
        written.append(manifest_path)
    except Exception:
        # Never leave a partial identity that could be mistaken for a complete vault.
        for path in written:
            try:
                path.unlink()
            except OSError:
                pass
        raise

    return {
        "one_id": document["one_id"],
        "document": document,
        "manifest": manifest,
        "directory": str(root),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a local human ONE ID identity vault")
    parser.add_argument("create", choices=["create"])
    parser.add_argument("--directory", required=True, help="new local directory; never a Git repository")
    parser.add_argument("--display-name", required=True)
    parser.add_argument("--guardian-count", type=int, default=3)
    parser.add_argument("--recovery-threshold", type=int, default=2)
    args = parser.parse_args()

    def prompt(label: str) -> str:
        return getpass.getpass(f"{label} passphrase (minimum 14 characters): ")

    result = provision_human_one_id(
        args.directory, args.display_name, prompt,
        guardian_count=args.guardian_count,
        recovery_threshold=args.recovery_threshold,
    )
    print(json.dumps({
        "status": "created",
        "one_id": result["one_id"],
        "directory": result["directory"],
        "manifest": str(Path(result["directory"]) / "identity-vault.json"),
        "warning": "Keep this directory offline and out of Git. Distribute guardian custody independently.",
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
