from datetime import datetime, timedelta, timezone
import secrets

import pytest

from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import (
    DistributedOneIDError, GuardianNode, SQLiteRegistry, sign_recovery_request,
)
from ocw_node.one_id import (
    _document_hash, _public_key_text, create_one_id, recover_one_id,
    rotate_controller_key,
)


def make_identity():
    controller, _ = generate_keypair()
    guardians = {f"g{i}": generate_keypair()[0] for i in range(3)}
    doc = create_one_id(
        "ai_agent", controller,
        [(gid, key.public_key()) for gid, key in guardians.items()],
        recovery_threshold=2,
    )
    return doc, controller, guardians


def make_request(doc, replacement, issued):
    request = {
        "protocol": "ocw",
        "protocol_version": "0.1.0",
        "request_id": secrets.token_urlsafe(24),
        "one_id": doc["one_id"],
        "previous_revision": doc["revision"],
        "previous_document_hash": _document_hash(doc),
        "new_controller_public_key": _public_key_text(replacement.public_key()),
        "issued_at": issued.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "expires_at": (issued + timedelta(hours=1)).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    return sign_recovery_request(request, replacement)


def test_registry_registers_genesis_and_rejects_duplicate(tmp_path):
    doc, _, _ = make_identity()
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    registry.register_genesis(doc)
    assert registry.get_current(doc["one_id"]) == doc
    with pytest.raises(DistributedOneIDError, match="already registered"):
        registry.register_genesis(doc)


def test_registry_commits_valid_key_rotation(tmp_path):
    doc, controller, _ = make_identity()
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    registry.register_genesis(doc)
    replacement, _ = generate_keypair()
    rotated = rotate_controller_key(doc, controller, replacement)
    registry.commit_transition(rotated)
    assert registry.get_current(doc["one_id"]) == rotated
    assert [item["revision"] for item in registry.history(doc["one_id"])] == [1, 2]


def test_registry_rejects_stale_or_skipped_revision(tmp_path):
    doc, controller, _ = make_identity()
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    registry.register_genesis(doc)
    replacement, _ = generate_keypair()
    rotated = rotate_controller_key(doc, controller, replacement)
    skipped = dict(rotated)
    skipped["revision"] = 3
    with pytest.raises(DistributedOneIDError, match="stale or skips"):
        registry.commit_transition(skipped)


def test_guardians_approve_and_registry_consumes_recovery_request_once(tmp_path):
    doc, _, guardians = make_identity()
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    registry.register_genesis(doc)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    replacement, _ = generate_keypair()
    request = make_request(doc, replacement, now)
    approvals = [
        GuardianNode("g0", guardians["g0"]).approve(doc, request, now=now),
        GuardianNode("g1", guardians["g1"]).approve(doc, request, now=now),
    ]
    recovered = recover_one_id(
        doc, replacement, approvals, request["request_id"], request["issued_at"]
    )
    registry.commit_transition(recovered, request_id=request["request_id"], now=now)
    assert registry.get_current(doc["one_id"]) == recovered

    # A new revision cannot reuse a previously consumed request identifier.
    next_key, _ = generate_keypair()
    next_request = dict(make_request(recovered, next_key, now))
    next_request["request_id"] = request["request_id"]
    next_request = sign_recovery_request(
        {k: v for k, v in next_request.items() if k != "requester_signature"}, next_key
    )
    next_approvals = [
        GuardianNode("g0", guardians["g0"]).approve(recovered, next_request, now=now),
        GuardianNode("g1", guardians["g1"]).approve(recovered, next_request, now=now),
    ]
    second_recovery = recover_one_id(
        recovered, next_key, next_approvals, next_request["request_id"], next_request["issued_at"]
    )
    with pytest.raises(DistributedOneIDError, match="already been consumed"):
        registry.commit_transition(second_recovery, request_id=next_request["request_id"], now=now)


def test_guardian_rejects_request_with_wrong_prior_hash(tmp_path):
    doc, _, guardians = make_identity()
    replacement, _ = generate_keypair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    request = make_request(doc, replacement, now)
    request["previous_document_hash"] = "A" * 43
    request = sign_recovery_request(
        {k: v for k, v in request.items() if k != "requester_signature"}, replacement
    )
    with pytest.raises(DistributedOneIDError, match="different previous document"):
        GuardianNode("g0", guardians["g0"]).approve(doc, request, now=now)


def test_guardian_rejects_expired_request(tmp_path):
    doc, _, guardians = make_identity()
    replacement, _ = generate_keypair()
    issued = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=2)
    request = make_request(doc, replacement, issued)
    now = issued + timedelta(hours=2)
    with pytest.raises(DistributedOneIDError, match="expired"):
        GuardianNode("g0", guardians["g0"]).approve(doc, request, now=now)


def test_guardian_rejects_tampered_signed_request():
    doc, _, guardians = make_identity()
    replacement, _ = generate_keypair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    request = make_request(doc, replacement, now)
    request["expires_at"] = (now + timedelta(minutes=30)).isoformat(timespec="seconds").replace("+00:00", "Z")
    with pytest.raises(DistributedOneIDError):
        GuardianNode("g0", guardians["g0"]).approve(doc, request, now=now)



def test_consensus_applier_is_atomic_idempotent_and_rejects_conflicting_height(tmp_path):
    from ocw_node.bft import value_digest

    doc, _, _ = make_identity()
    registry = SQLiteRegistry(tmp_path / "consensus-registry.sqlite")
    command = {"operation": "identity.genesis", "document": doc}
    digest = value_digest(command)
    assert registry.apply_consensus_command(4, 1, command, digest) is True
    assert registry.get_current(doc["one_id"]) == doc
    assert registry.apply_consensus_command(4, 1, command, digest) is False
    conflicting = {"operation": "identity.genesis", "document": {**doc, "display_name": "other"}}
    with pytest.raises(DistributedOneIDError, match="conflicting command"):
        registry.apply_consensus_command(4, 1, conflicting, value_digest(conflicting))


def test_consensus_applier_commits_valid_transition_and_rejects_replay(tmp_path):
    from ocw_node.bft import value_digest

    doc, controller, _ = make_identity()
    registry = SQLiteRegistry(tmp_path / "consensus-transition.sqlite")
    registry.register_genesis(doc)
    replacement, _ = generate_keypair()
    rotated = rotate_controller_key(doc, controller, replacement)
    command = {"operation": "identity.transition", "document": rotated}
    digest = value_digest(command)
    assert registry.apply_consensus_command(4, 2, command, digest) is True
    assert registry.get_current(doc["one_id"]) == rotated
    assert registry.apply_consensus_command(4, 2, command, digest) is False


def test_consensus_prevote_validation_is_read_only_and_rejects_duplicate_genesis(tmp_path):
    from ocw_node.bft import value_digest

    doc, _, _ = make_identity()
    registry = SQLiteRegistry(tmp_path / "pre-vote.sqlite")
    command = {"operation": "identity.genesis", "document": doc}
    registry.validate_consensus_command(2, 7, command, value_digest(command))
    assert registry.get_current(doc["one_id"]) is None
    registry.register_genesis(doc)
    with pytest.raises(DistributedOneIDError, match="already registered"):
        registry.validate_consensus_command(2, 8, command, value_digest(command))


def test_consensus_prevote_validation_accepts_valid_rotation_and_rejects_stale_revision(tmp_path):
    from ocw_node.bft import value_digest

    doc, controller, _ = make_identity()
    registry = SQLiteRegistry(tmp_path / "pre-vote-rotation.sqlite")
    registry.register_genesis(doc)
    replacement, _ = generate_keypair()
    rotated = rotate_controller_key(doc, controller, replacement)
    command = {"operation": "identity.transition", "document": rotated}
    registry.validate_consensus_command(3, 1, command, value_digest(command))
    assert registry.get_current(doc["one_id"]) == doc
    registry.commit_transition(rotated)
    with pytest.raises(DistributedOneIDError, match="stale or skips"):
        registry.validate_consensus_command(3, 2, command, value_digest(command))


def test_consensus_prevote_validation_rejects_transition_without_registered_identity(tmp_path):
    from ocw_node.bft import value_digest

    doc, controller, _ = make_identity()
    replacement, _ = generate_keypair()
    rotated = rotate_controller_key(doc, controller, replacement)
    command = {"operation": "identity.transition", "document": rotated}
    registry = SQLiteRegistry(tmp_path / "empty-pre-vote.sqlite")
    with pytest.raises(DistributedOneIDError, match="not registered"):
        registry.validate_consensus_command(1, 0, command, value_digest(command))


def test_guardian_decision_survives_restart_and_exact_replay(tmp_path):
    doc, _, guardians = make_identity()
    replacement, _ = generate_keypair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    request = make_request(doc, replacement, now)
    db_path = tmp_path / "guardian-durable.sqlite"
    first = GuardianNode("g0", guardians["g0"], db_path)
    approval = first.approve(doc, request, now=now)
    first._decision_db_connection.close()
    restarted = GuardianNode("g0", guardians["g0"], db_path)
    assert restarted.approve(doc, request, now=now) == approval


def test_guardian_rejects_conflicting_request_id_after_restart(tmp_path):
    doc, _, guardians = make_identity()
    first_key, _ = generate_keypair()
    second_key, _ = generate_keypair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    first_request = make_request(doc, first_key, now)
    db_path = tmp_path / "guardian-conflict.sqlite"
    guardian = GuardianNode("g0", guardians["g0"], db_path)
    guardian.approve(doc, first_request, now=now)
    guardian._decision_db_connection.close()
    second_request = make_request(doc, second_key, now)
    second_request["request_id"] = first_request["request_id"]
    second_request = sign_recovery_request(
        {k: v for k, v in second_request.items() if k != "requester_signature"}, second_key
    )
    restarted = GuardianNode("g0", guardians["g0"], db_path)
    with pytest.raises(DistributedOneIDError, match="conflicting request"):
        restarted.approve(doc, second_request, now=now)
