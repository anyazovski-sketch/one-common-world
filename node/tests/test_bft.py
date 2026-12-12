import hashlib
from collections import deque

import pytest

from ocw_node.bft import BFTError, BFTStateMachine, value_digest
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair


def setup_nodes(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(3, {name: key.public_key() for name, key in keys.items()}, 1)
    nodes = {
        name: BFTStateMachine(name, key, members, tmp_path / f"{name}.sqlite")
        for name, key in keys.items()
    }
    return nodes


def deliver(nodes, initial, blocked_kinds=()):
    queue = deque()
    for sender, messages in initial:
        for message in messages:
            if message["kind"] not in blocked_kinds:
                queue.append((sender, message))
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient, node in nodes.items():
            if recipient == sender:
                continue
            outbound = node.receive(message)
            for item in outbound:
                if item["kind"] not in blocked_kinds:
                    queue.append((recipient, item))
        steps += 1
        assert steps < 1000, "message loop did not converge"


def test_bft_propose_prepare_commit_finalizes_on_all_replicas(tmp_path):
    nodes = setup_nodes(tmp_path)
    value = {"operation": "identity.transition", "one_id": "one:test", "revision": 2}
    outbound = nodes["v0"].propose(10, value)
    deliver(nodes, [("v0", outbound)])
    for node in nodes.values():
        state = node._state(10)
        assert state["committed_hash"] == value_digest(value)
        assert state["committed_value"] == value


def test_view_change_preserves_highest_prepared_value(tmp_path):
    nodes = setup_nodes(tmp_path)
    value = {"operation": "identity.transition", "one_id": "one:test", "revision": 2}
    initial = nodes["v0"].propose(11, value)
    # Deliver proposal and prepare votes, but withhold COMMIT messages.
    deliver(nodes, [("v0", initial)], blocked_kinds=("COMMIT",))
    for node in nodes.values():
        assert node._state(11)["prepared_hash"] == value_digest(value)
        assert node._state(11)["committed_hash"] is None

    changes = []
    for name, node in nodes.items():
        changes.append((name, node.request_view_change(11, 1)))
    deliver(nodes, changes, blocked_kinds=("COMMIT",))
    for node in nodes.values():
        state = node._state(11)
        assert state["view"] == 1
        assert state["prepared_hash"] == value_digest(value)
        assert state["committed_hash"] is None

    # A second leader rotation must carry the persisted prepared certificate too.
    changes_again = [(name, node.request_view_change(11, 2)) for name, node in nodes.items()]
    deliver(nodes, changes_again, blocked_kinds=("COMMIT",))
    for node in nodes.values():
        state = node._state(11)
        assert state["view"] == 2
        assert state["prepared_hash"] == value_digest(value)


def test_new_view_cannot_replace_a_prepared_value(tmp_path):
    nodes = setup_nodes(tmp_path)
    value = {"operation": "identity.transition", "one_id": "one:test", "revision": 2}
    initial = nodes["v0"].propose(12, value)
    deliver(nodes, [("v0", initial)], blocked_kinds=("COMMIT",))
    changes = [(name, node.request_view_change(12, 1)) for name, node in nodes.items()]
    deliver(nodes, changes, blocked_kinds=("COMMIT",))

    leader = nodes["v1"]
    with pytest.raises(BFTError, match="only the designated leader|locked"):
        leader.propose(12, {"operation": "identity.transition", "one_id": "one:test", "revision": 99})


def test_view_change_requires_quorum_and_valid_prepared_proof(tmp_path):
    nodes = setup_nodes(tmp_path)
    value = {"operation": "identity.transition", "one_id": "one:test", "revision": 2}
    outbound = nodes["v0"].propose(13, value)
    deliver(nodes, [("v0", outbound)], blocked_kinds=("COMMIT",))
    # Only one validator requests a view change; no NEW_VIEW can be formed.
    messages = nodes["v0"].request_view_change(13, 1)
    deliver(nodes, [("v0", messages)], blocked_kinds=("COMMIT",))
    assert all(node._state(13)["view"] == 0 for node in nodes.values())


def test_bft_state_survives_restart_and_rejects_equivocation(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(3, {name: key.public_key() for name, key in keys.items()}, 1)
    db = tmp_path / "persist.sqlite"
    node = BFTStateMachine("v0", keys["v0"], members, db)
    node.propose(14, {"x": 1})
    restarted = BFTStateMachine("v0", keys["v0"], members, db)
    with pytest.raises(Exception):
        restarted.propose(14, {"x": 2})


def test_removed_validator_keeps_epoch_verification_context_but_cannot_vote(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    old = ValidatorSet(30, {name: key.public_key() for name, key in keys.items()}, 1)
    node = BFTStateMachine("v0", keys["v0"], old, tmp_path / "retired.sqlite")
    new_keys = {f"n{i}": generate_keypair()[0] for i in range(4)}
    new = ValidatorSet(31, {name: key.public_key() for name, key in new_keys.items()}, 1)
    # First commit the required old-epoch transition anchor.
    from ocw_node.epoch_transition import transition_hash, build_transition
    transition = build_transition(old, {name: key.public_key() for name, key in new_keys.items()}, 1, 41)
    digest = transition_hash(transition)
    command = {"operation": "validator.epoch_transition", "transition_hash": digest}
    # Simulate the durable result of a previously verified 2f+1 commit certificate.
    node._save_state(40, prepared_view=0, prepared_hash=value_digest(command),
                     prepared_value=command, committed_hash=value_digest(command),
                     committed_value=command)
    assert node.activate_validator_set(new, 41, digest, transition["new_set_hash"]) is False
    assert node.members.epoch == 31
    assert node.active is False
    with pytest.raises(BFTError, match="not an active validator"):
        node.propose(41, {"x": "must not be voted"})
 
