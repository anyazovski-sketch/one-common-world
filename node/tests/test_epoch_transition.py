import pytest

from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.epoch_transition import (
    EpochTransitionError, EpochTransitionStore, ZERO_HASH, approve_transition,
    build_transition, transition_hash, validator_set_hash,
)


def keys(prefix, count=4):
    return {f"{prefix}{i}": generate_keypair()[0] for i in range(count)}


def validator_set(epoch, private_keys):
    return ValidatorSet(epoch, {name: key.public_key() for name, key in private_keys.items()}, 1)


def certificate(old_keys, new_keys, activation=100, previous=ZERO_HASH):
    old_set = validator_set(0, old_keys)
    transition = build_transition(old_set, {name: key.public_key() for name, key in new_keys.items()},
                                  1, activation, previous)
    return transition, approve_transition(transition, old_keys, new_keys)


def test_quorum_authorized_transition_and_activation_boundary(tmp_path):
    old, new = keys("old"), keys("new")
    transition, cert = certificate(old, new)
    store = EpochTransitionStore(tmp_path / "epochs.db", validator_set(0, old))
    assert store.add(cert) is True
    assert store.validator_set_for(99).epoch == 0
    assert store.validator_set_for(100).epoch == 1
    assert store.latest_set.epoch == 1


def test_old_set_quorum_is_required(tmp_path):
    old, new = keys("old"), keys("new")
    transition, cert = certificate(old, new)
    cert["old_votes"] = cert["old_votes"][:2]
    store = EpochTransitionStore(tmp_path / "epochs.db", validator_set(0, old))
    with pytest.raises(EpochTransitionError, match="below required threshold"):
        store.add(cert)


def test_every_new_validator_must_prove_key_possession(tmp_path):
    old, new = keys("old"), keys("new")
    _, cert = certificate(old, new)
    cert["new_key_proofs"] = cert["new_key_proofs"][:-1]
    store = EpochTransitionStore(tmp_path / "epochs.db", validator_set(0, old))
    with pytest.raises(EpochTransitionError, match="below required threshold"):
        store.add(cert)


def test_tampered_membership_and_wrong_old_set_are_rejected(tmp_path):
    old, new = keys("old"), keys("new")
    _, cert = certificate(old, new)
    cert["transition"]["new_validators"][0]["validator_id"] = "attacker"
    store = EpochTransitionStore(tmp_path / "epochs.db", validator_set(0, old))
    with pytest.raises(EpochTransitionError):
        store.add(cert)
    other = validator_set(0, keys("other"))
    with pytest.raises(EpochTransitionError):
        EpochTransitionStore(tmp_path / "other.db", other).add(
            approve_transition(build_transition(other, {n:k.public_key() for n,k in new.items()}, 1, 100),
                               {n:k for n,k in list(keys("other2").items())[:0]}, new))


def test_sequential_epochs_and_replay_protection(tmp_path):
    old, new, third = keys("old"), keys("new"), keys("third")
    store = EpochTransitionStore(tmp_path / "epochs.db", validator_set(0, old))
    t1 = build_transition(validator_set(0, old), {n:k.public_key() for n,k in new.items()}, 1, 100)
    c1 = approve_transition(t1, old, new)
    assert store.add(c1)
    assert store.add(c1) is False
    t2 = build_transition(validator_set(1, new), {n:k.public_key() for n,k in third.items()}, 1, 200,
                          transition_hash(t1))
    c2 = approve_transition(t2, new, third)
    assert store.add(c2)
    assert store.validator_set_for(199).epoch == 1
    assert store.validator_set_for(200).epoch == 2
    with pytest.raises(EpochTransitionError):
        store.add(c1)


def test_activation_height_cannot_go_backwards_or_skip_epoch(tmp_path):
    old, new = keys("old"), keys("new")
    store = EpochTransitionStore(tmp_path / "epochs.db", validator_set(0, old))
    bad = build_transition(validator_set(0, old), {n:k.public_key() for n,k in new.items()}, 1, 100)
    cert = approve_transition(bad, old, new)
    cert["transition"]["to_epoch"] = 2
    with pytest.raises(EpochTransitionError):
        store.add(cert)


def test_chain_survives_restart_and_detects_conflicting_epoch(tmp_path):
    old, new, alternate = keys("old"), keys("new"), keys("alt")
    db = tmp_path / "epochs.db"
    store = EpochTransitionStore(db, validator_set(0, old))
    t1 = build_transition(validator_set(0, old), {n:k.public_key() for n,k in new.items()}, 1, 100)
    c1 = approve_transition(t1, old, new)
    assert store.add(c1)
    restarted = EpochTransitionStore(db, validator_set(0, old))
    assert restarted.latest_set.epoch == 1
    other = build_transition(validator_set(0, old), {n:k.public_key() for n,k in alternate.items()}, 1, 100)
    with pytest.raises(EpochTransitionError):
        restarted.add(approve_transition(other, old, alternate))
