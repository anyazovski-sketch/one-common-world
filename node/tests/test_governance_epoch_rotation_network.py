from collections import deque

import pytest

from ocw_node.bft import BFTError, BFTStateMachine
from ocw_node.commit_sync import CommitCertificateStore
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.epoch_transition import (
    EpochTransitionStore,
    approve_transition,
    build_transition,
    transition_hash,
    validator_set_hash,
)


def _keys(prefix, count=4):
    return {f"{prefix}{i}": generate_keypair()[0] for i in range(count)}


def _set(epoch, keys, fault_tolerance=1):
    return ValidatorSet(
        epoch, {name: key.public_key() for name, key in keys.items()}, fault_tolerance
    )


def _commit_from_partition(engines, active_ids, command, height):
    """Deterministic message delivery inside one network partition."""
    proposer = sorted(active_ids)[0]
    queue = deque((proposer, message) for message in engines[proposer].propose(height, command))
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient in active_ids:
            if recipient == sender:
                continue
            for outgoing in engines[recipient].receive(message):
                queue.append((recipient, outgoing))
        steps += 1
        assert steps < 500
    return engines[proposer]._state(height)["committed_hash"] is not None


def _transition(old_set, old_keys, new_set, new_keys, activation_height=1):
    statement = build_transition(
        old_set,
        {name: key.public_key() for name, key in new_keys.items()},
        new_set.fault_tolerance,
        activation_height=activation_height,
    )
    certificate = approve_transition(statement, old_keys, new_keys)
    return statement, certificate


def test_four_node_quorum_rotates_epoch_and_offline_node_rejoins_as_observer(tmp_path):
    old_keys = _keys("old")
    old_set = _set(0, old_keys)
    # Keep two existing keys; introduce two new validators and remove two old ones.
    new_keys = {
        "old0": old_keys["old0"],
        "old1": old_keys["old1"],
        "new2": generate_keypair()[0],
        "new3": generate_keypair()[0],
    }
    new_set = _set(1, new_keys)
    statement, transition_certificate = _transition(old_set, old_keys, new_set, new_keys)

    engines = {
        name: BFTStateMachine(name, key, old_set, tmp_path / f"{name}.sqlite")
        for name, key in old_keys.items()
    }
    transition_command = {
        "operation": "validator.epoch_transition",
        "transition_hash": transition_hash(statement),
    }

    # 3/1 partition: three old validators finalize the transition; old3 is offline.
    assert _commit_from_partition(engines, ["old0", "old1", "old2"],
                                  transition_command, height=0)
    assert engines["old3"]._state(0)["committed_hash"] is None
    source_archive = CommitCertificateStore(
        tmp_path / "source-certificates.sqlite", engines["old0"]
    )
    anchor = source_archive.build_local(0)

    # Online nodes verify the transition certificate and the old-set BFT anchor.
    epoch_store = EpochTransitionStore(tmp_path / "epochs.sqlite", old_set)
    assert epoch_store.add(transition_certificate) is True
    assert epoch_store.record_commit_anchor(1, anchor, old_set) is True
    assert epoch_store.validator_set_for_epoch(1).epoch == 1

    assert engines["old0"].activate_validator_set(
        new_set, 1, transition_hash(statement), validator_set_hash(new_set)
    ) is True
    assert engines["old1"].activate_validator_set(
        new_set, 1, transition_hash(statement), validator_set_hash(new_set)
    ) is True
    assert engines["old2"].activate_validator_set(
        new_set, 1, transition_hash(statement), validator_set_hash(new_set)
    ) is False
    with pytest.raises(BFTError, match="active validator"):
        engines["old2"].propose(1, {"operation": "must-not-be-signed"})

    # The offline node obtains the certificate from a peer, verifies it locally,
    # persists the old-epoch commit, and then applies the same verified transition.
    offline_archive = CommitCertificateStore(
        tmp_path / "offline-certificates.sqlite", engines["old3"], registry=object()
    )
    assert offline_archive.import_and_apply(anchor) is False
    assert engines["old3"]._state(0)["committed_hash"] == anchor["value_hash"]
    assert epoch_store.record_commit_anchor(1, anchor, old_set) is False
    assert engines["old3"].activate_validator_set(
        new_set, 1, transition_hash(statement), validator_set_hash(new_set)
    ) is False
    with pytest.raises(BFTError, match="active validator"):
        engines["old3"].propose(1, {"operation": "stale-validator-signature"})

    # A newly admitted validator can activate only with the matching private key.
    newcomer = BFTStateMachine(
        "old0", old_keys["old0"], old_set, tmp_path / "newcomer.sqlite"
    )
    assert newcomer.rotate_epoch(new_set, new_keys["new2"]) is True
    assert newcomer.validator_id == "new2"
    assert newcomer.members.epoch == 1


def test_two_two_partition_cannot_commit_epoch_transition(tmp_path):
    keys = _keys("v")
    members = _set(7, keys)
    engines = {
        name: BFTStateMachine(name, key, members, tmp_path / f"{name}.sqlite")
        for name, key in keys.items()
    }
    command = {
        "operation": "validator.epoch_transition",
        "transition_hash": "a" * 64,
    }
    assert _commit_from_partition(engines, ["v0", "v1"], command, height=0) is False
    assert all(engine._state(0)["committed_hash"] is None for engine in engines.values())


def test_new_epoch_two_two_partition_cannot_commit_and_old_epoch_messages_are_rejected(tmp_path):
    old_keys = _keys("old")
    new_keys = _keys("new")
    old_set, new_set = _set(2, old_keys), _set(3, new_keys)
    old_engine = BFTStateMachine("old0", old_keys["old0"], old_set, tmp_path / "old.sqlite")
    stale_message = old_engine.propose(0, {"operation": "old-epoch-command"})[0]

    new_engines = {
        name: BFTStateMachine(name, key, new_set, tmp_path / f"new-{name}.sqlite")
        for name, key in new_keys.items()
    }
    with pytest.raises(BFTError, match="different validator epoch"):
        new_engines["new0"].receive(stale_message)

    command = {"operation": "new-epoch-command"}
    assert _commit_from_partition(new_engines, ["new0", "new1"], command, height=0) is False
    assert all(engine._state(0)["committed_hash"] is None for engine in new_engines.values())


def test_restart_after_old_epoch_commit_can_finish_verified_activation(tmp_path):
    old_keys = _keys("old")
    new_keys = {
        "old0": old_keys["old0"],
        "new1": generate_keypair()[0],
        "new2": generate_keypair()[0],
        "new3": generate_keypair()[0],
    }
    old_set, new_set = _set(11, old_keys), _set(12, new_keys)
    statement, transition_certificate = _transition(old_set, old_keys, new_set, new_keys)

    database = tmp_path / "restartable-validator.sqlite"
    engines = {
        name: BFTStateMachine(
            name, key, old_set,
            database if name == "old0" else tmp_path / f"peer-{name}.sqlite"
        )
        for name, key in old_keys.items()
    }
    command = {
        "operation": "validator.epoch_transition",
        "transition_hash": transition_hash(statement),
    }
    assert _commit_from_partition(engines, ["old0", "old1", "old2", "old3"],
                                  command, height=0)
    archive = CommitCertificateStore(tmp_path / "restart-source.sqlite", engines["old0"])
    anchor = archive.build_local(0)

    epochs = EpochTransitionStore(tmp_path / "restart-epochs.sqlite", old_set)
    assert epochs.add(transition_certificate) is True
    assert epochs.record_commit_anchor(12, anchor, old_set) is True

    # Persist the old-epoch BFT state, simulate a process restart, then activate.
    persistent = BFTStateMachine("old0", old_keys["old0"], old_set, database)
    assert persistent._state(0)["committed_hash"] == anchor["value_hash"]
    restarted = BFTStateMachine("old0", old_keys["old0"], old_set, database)
    assert restarted.activate_validator_set(
        new_set, 1, transition_hash(statement), validator_set_hash(new_set)
    ) is True
    assert restarted.members.epoch == 12
