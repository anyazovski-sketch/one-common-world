import hashlib

import pytest

from ocw_node.consensus import (
    ConsensusError, PersistentVoteStore, ValidatorSet, create_vote,
    verify_quorum_certificate, verify_vote,
)
from ocw_node.crypto import generate_keypair


def validator_set(f=1):
    keys = {f"v{i}": generate_keypair()[0] for i in range(3 * f + 1)}
    return keys, ValidatorSet(7, {name: key.public_key() for name, key in keys.items()}, f)


def value_hash(label="candidate"):
    return hashlib.sha256(label.encode()).hexdigest()


def test_validator_set_requires_byzantine_quorum_bounds():
    keys = {f"v{i}": generate_keypair()[0].public_key() for i in range(3)}
    with pytest.raises(ConsensusError, match="3f"):
        ValidatorSet(1, keys, 1)


def test_valid_vote_and_quorum_certificate():
    keys, members = validator_set()
    votes = [
        create_vote(keys[name], name, 7, 12, 0, "PREPARE", value_hash())
        for name in ("v0", "v1", "v2")
    ]
    assert verify_vote(votes[0], members)
    qc = verify_quorum_certificate(votes, members)
    assert qc["quorum"] == 3
    assert qc["height"] == 12
    assert qc["phase"] == "PREPARE"


def test_quorum_certificate_rejects_below_threshold():
    keys, members = validator_set()
    votes = [
        create_vote(keys[name], name, 7, 12, 0, "COMMIT", value_hash())
        for name in ("v0", "v1")
    ]
    with pytest.raises(ConsensusError, match="below"):
        verify_quorum_certificate(votes, members)


def test_quorum_certificate_rejects_duplicate_signer():
    keys, members = validator_set()
    vote = create_vote(keys["v0"], "v0", 7, 12, 0, "PREPARE", value_hash())
    with pytest.raises(ConsensusError, match="duplicate"):
        verify_quorum_certificate([vote, vote, vote], members)


def test_quorum_certificate_rejects_mixed_values():
    keys, members = validator_set()
    votes = [
        create_vote(keys[name], name, 7, 12, 0, "PREPARE",
                    value_hash("A" if name != "v2" else "B"))
        for name in ("v0", "v1", "v2")
    ]
    with pytest.raises(ConsensusError, match="conflicting"):
        verify_quorum_certificate(votes, members)


def test_vote_rejects_tampering_and_wrong_epoch():
    keys, members = validator_set()
    vote = create_vote(keys["v0"], "v0", 7, 12, 0, "PREPARE", value_hash())
    tampered = dict(vote, height=13)
    with pytest.raises(ConsensusError, match="signature"):
        verify_vote(tampered, members)
    other_epoch = ValidatorSet(8, members.validators, 1)
    with pytest.raises(ConsensusError, match="different validator epoch"):
        verify_vote(vote, other_epoch)


def test_persistent_vote_lock_survives_restart_and_allows_idempotent_retry(tmp_path):
    keys, members = validator_set()
    db = tmp_path / "votes.sqlite"
    first = PersistentVoteStore(db).cast_vote(
        keys["v0"], "v0", members, 12, 0, "PREPARE", value_hash("A")
    )
    second = PersistentVoteStore(db).cast_vote(
        keys["v0"], "v0", members, 12, 0, "PREPARE", value_hash("A")
    )
    assert first == second
    with pytest.raises(ConsensusError, match="prevents equivocation"):
        PersistentVoteStore(db).cast_vote(
            keys["v0"], "v0", members, 12, 0, "PREPARE", value_hash("B")
        )


def test_vote_store_rejects_non_member_or_wrong_local_key(tmp_path):
    keys, members = validator_set()
    outsider, _ = generate_keypair()
    with pytest.raises(ConsensusError, match="not in the active"):
        PersistentVoteStore(tmp_path / "votes.sqlite").cast_vote(
            outsider, "outsider", members, 1, 0, "PREPARE", value_hash()
        )
    with pytest.raises(ConsensusError, match="does not match"):
        PersistentVoteStore(tmp_path / "votes.sqlite").cast_vote(
            outsider, "v0", members, 1, 0, "PREPARE", value_hash()
        )
