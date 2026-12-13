from pathlib import Path
import stat

import pytest
from cryptography.hazmat.primitives import serialization

from ocw_node.one_id import decrypt_private_key, verify_one_id
from ocw_node.identity_provisioning import ProvisioningError, provision_human_one_id


def password_provider(values):
    def provide(label):
        return values[label]
    return provide


def test_provisioning_creates_signed_human_identity_and_encrypted_keys(tmp_path):
    values = {}
    for label in ["controller", "guardian-1", "guardian-2", "guardian-3"]:
        values[label] = label + "-a-strong-test-passphrase"
        values[label + " confirmation"] = values[label]
    target = tmp_path / "founder-vault"
    result = provision_human_one_id(target, "Founder", password_provider(values))

    assert verify_one_id(result["document"])
    assert result["document"]["participant_type"] == "human"
    assert result["one_id"] == result["document"]["one_id"]
    assert (target / "one-id.json").is_file()
    assert (target / "identity-vault.json").is_file()
    for label in ["controller", "guardian-1", "guardian-2", "guardian-3"]:
        path = target / "encrypted-keys" / (label + ".pk8.pem.enc")
        assert path.is_file()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        key = decrypt_private_key(path.read_bytes(), values[label].encode())
        assert key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )


def test_provisioning_refuses_nonempty_destination(tmp_path):
    target = tmp_path / "not-empty"
    target.mkdir()
    (target / "keep.txt").write_text("keep")
    with pytest.raises(ProvisioningError, match="refusing to overwrite"):
        provision_human_one_id(target, "Founder", lambda _: "long-enough-passphrase")


def test_provisioning_rejects_weak_password_before_writing_keys(tmp_path):
    target = tmp_path / "weak"
    with pytest.raises(ProvisioningError, match="at least 14"):
        provision_human_one_id(target, "Founder", lambda _: "short")
    assert not list((target / "encrypted-keys").glob("*.enc"))


def test_provisioning_rejects_password_mismatch(tmp_path):
    calls = iter(["a-strong-passphrase-1", "a-strong-passphrase-2"])
    with pytest.raises(ProvisioningError, match="do not match"):
        provision_human_one_id(tmp_path / "mismatch", "Founder", lambda _: next(calls))


def test_provisioning_refuses_git_worktree(tmp_path):
    repo = tmp_path / "checkout"
    repo.mkdir()
    (repo / ".git").mkdir()
    with pytest.raises(ProvisioningError, match="outside every Git"):
        provision_human_one_id(repo / "private-vault", "Founder", lambda _: "long-enough-passphrase")
