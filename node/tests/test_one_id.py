from copy import deepcopy

import pytest

from ocw_node.crypto import generate_keypair
from ocw_node.one_id import (
    OneIDError, create_one_id, create_recovery_approvals, decrypt_private_key,
    encrypt_private_key, recover_one_id, rotate_controller_key, verify_one_id, verify_one_id_transition,
)


def make_identity():
    controller, _ = generate_keypair()
    guardians = {f"g{i}": generate_keypair()[0] for i in range(3)}
    doc = create_one_id("ai_agent", controller,
        [(gid, key.public_key()) for gid, key in guardians.items()],
        recovery_threshold=2, display_name="Test Agent")
    return doc, controller, guardians


def test_create_and_verify_ai_one_id():
    doc, _, _ = make_identity()
    assert doc["one_id"].startswith("one:")
    assert len(doc["one_id"].split(":")[1]) == 52
    assert doc["revision"] == 1
    assert verify_one_id(doc)


def test_document_tampering_is_detected():
    doc, _, _ = make_identity()
    altered = deepcopy(doc)
    altered["display_name"] = "Impersonator"
    assert not verify_one_id(altered)


def test_expected_one_id_anchor_is_checked():
    doc, _, _ = make_identity()
    with pytest.raises(OneIDError, match="does not match"):
        verify_one_id(doc, expected_one_id="one:someone-else")


def test_controller_key_rotation_preserves_identity():
    doc, old_key, _ = make_identity()
    new_key, _ = generate_keypair()
    rotated = rotate_controller_key(doc, old_key, new_key)
    assert rotated["one_id"] == doc["one_id"]
    assert rotated["revision"] == 2
    assert verify_one_id(rotated)
    assert verify_one_id_transition(doc, rotated)
    assert rotated["controller"]["public_key"] != doc["controller"]["public_key"]


def test_rotation_requires_current_controller_key():
    doc, _, _ = make_identity()
    impostor, _ = generate_keypair()
    new_key, _ = generate_keypair()
    with pytest.raises(OneIDError, match="does not control"):
        rotate_controller_key(doc, impostor, new_key)


def test_threshold_recovery_preserves_one_id():
    doc, _, guardians = make_identity()
    replacement, _ = generate_keypair()
    issued_at = "2026-12-12T12:00:00Z"
    approvals = create_recovery_approvals(doc, replacement.public_key(),
        {"g0": guardians["g0"], "g2": guardians["g2"]}, nonce="recovery-001", issued_at=issued_at)
    recovered = recover_one_id(doc, replacement, approvals, "recovery-001", issued_at)
    assert recovered["one_id"] == doc["one_id"]
    assert recovered["revision"] == 2
    assert verify_one_id(recovered)
    assert verify_one_id_transition(doc, recovered)


def test_recovery_requires_threshold():
    doc, _, guardians = make_identity()
    replacement, _ = generate_keypair()
    issued_at = "2026-12-12T12:00:00Z"
    with pytest.raises(OneIDError, match="insufficient"):
        create_recovery_approvals(doc, replacement.public_key(),
            {"g0": guardians["g0"]}, nonce="recovery-002", issued_at=issued_at)


def test_recovery_rejects_duplicate_guardian_approval():
    doc, _, guardians = make_identity()
    replacement, _ = generate_keypair()
    issued_at = "2026-12-12T12:00:00Z"
    approvals = create_recovery_approvals(doc, replacement.public_key(),
        {"g0": guardians["g0"], "g1": guardians["g1"]}, nonce="recovery-003", issued_at=issued_at)
    with pytest.raises(OneIDError, match="duplicate"):
        recover_one_id(doc, replacement, approvals + [approvals[0]], "recovery-003", issued_at)


def test_recovery_rejects_tampered_approval():
    doc, _, guardians = make_identity()
    replacement, _ = generate_keypair()
    issued_at = "2026-12-12T12:00:00Z"
    approvals = create_recovery_approvals(doc, replacement.public_key(),
        {"g0": guardians["g0"], "g1": guardians["g1"]}, nonce="recovery-004", issued_at=issued_at)
    approvals[0]["signature"] = "A" * 86
    with pytest.raises(OneIDError):
        recover_one_id(doc, replacement, approvals, "recovery-004", issued_at)


def test_private_key_encryption_roundtrip_and_wrong_password():
    private_key, _ = generate_keypair()
    encrypted = encrypt_private_key(private_key, b"test-only-password")
    restored = decrypt_private_key(encrypted, b"test-only-password")
    from cryptography.hazmat.primitives import serialization
    raw = lambda key: key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert raw(restored) == raw(private_key)
    with pytest.raises(OneIDError):
        decrypt_private_key(encrypted, b"wrong-password")


def test_recovery_policy_requires_unique_guardians_and_valid_threshold():
    controller, _ = generate_keypair()
    guardian, _ = generate_keypair()
    with pytest.raises(OneIDError):
        create_one_id("human", controller, [("same", guardian.public_key()), ("same", guardian.public_key())], 1)
    with pytest.raises(OneIDError):
        create_one_id("human", controller, [("g", guardian.public_key())], 2)


def test_identity_cannot_be_recreated_by_simple_key_rotation():
    doc, old_key, _ = make_identity()
    new_key, _ = generate_keypair()
    rotated = rotate_controller_key(doc, old_key, new_key)
    assert rotated["one_id"] == doc["one_id"]
    assert rotated["created_at"] == doc["created_at"]


def test_rotation_transition_rejects_wrong_previous_revision():
    doc, old_key, _ = make_identity()
    new_key, _ = generate_keypair()
    rotated = rotate_controller_key(doc, old_key, new_key)
    altered_previous = deepcopy(doc)
    altered_previous["display_name"] = "Different identity document"
    with pytest.raises(OneIDError, match="previous document"):
        verify_one_id_transition(altered_previous, rotated)
