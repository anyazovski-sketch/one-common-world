import pytest

from ocw_node.bft import BFTError, BFTStateMachine
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair


def _members(epoch, entries):
    return ValidatorSet(epoch, {name: key.public_key() for name, key in entries.items()}, 1)


def test_bft_epoch_rotation_demotes_removed_validator_and_rejoins_with_verified_key(tmp_path):
    local_key = generate_keypair()[0]
    other_keys = [generate_keypair()[0] for _ in range(3)]
    initial = _members(0, {"old-local": local_key, **{f"old-{i}": key for i, key in enumerate(other_keys)}})
    engine = BFTStateMachine("old-local", local_key, initial, tmp_path / "bft.sqlite")

    replacement_keys = [generate_keypair()[0] for _ in range(4)]
    replacement = _members(1, {f"new-{i}": key for i, key in enumerate(replacement_keys)})
    assert engine.rotate_epoch(replacement) is False
    assert engine.members.epoch == 1
    assert engine.is_validator is False
    assert engine.active is False
    with pytest.raises(BFTError, match="not an active validator"):
        engine.propose(0, {"operation": "test"})

    rejoin = _members(2, {"rejoined-local": local_key,
                           **{f"rejoin-{i}": key for i, key in enumerate(replacement_keys[:3])}})
    assert engine.rotate_epoch(rejoin) is True
    assert engine.members.epoch == 2
    assert engine.validator_id == "rejoined-local"
    assert engine.is_validator is True
    assert engine.active is True


def test_bft_epoch_rotation_rejects_skipped_or_replayed_epoch(tmp_path):
    local_key = generate_keypair()[0]
    peers = [generate_keypair()[0] for _ in range(3)]
    initial = _members(4, {"local": local_key, **{f"peer-{i}": key for i, key in enumerate(peers)}})
    engine = BFTStateMachine("local", local_key, initial, tmp_path / "bft.sqlite")
    next_set = _members(5, {"local": local_key, **{f"next-{i}": key for i, key in enumerate(peers)}})
    with pytest.raises(BFTError, match="exactly one"):
        engine.rotate_epoch(ValidatorSet(6, next_set.validators, 1))
    assert engine.members.epoch == 4
    assert engine.rotate_epoch(next_set) is True
    with pytest.raises(BFTError, match="exactly one"):
        engine.rotate_epoch(next_set)
