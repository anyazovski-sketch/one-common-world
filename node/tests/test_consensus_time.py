import pytest

from ocw_node.consensus_time import (
    ConsensusTime, ConsensusTimeError, ballot_set_commitment,
    verify_ballot_set_commitment, governance_state_commitment,
    verify_governance_state_commitment,
)


def test_logical_time_uses_only_verified_bft_positions_and_crosses_epochs():
    clock = ConsensusTime({0: 0, 1: 100})
    assert clock.tick(0, 99) == 99
    assert clock.tick(1, 0) == 100
    deadline = clock.deadline(0, 90, 15)
    assert deadline == 105
    assert not clock.is_due(1, 4, deadline)
    assert clock.is_due(1, 5, deadline)


def test_unverified_epoch_and_invalid_duration_fail_closed():
    clock = ConsensusTime({0: 0})
    with pytest.raises(ConsensusTimeError):
        clock.tick(1, 0)
    with pytest.raises(ConsensusTimeError):
        clock.deadline(0, 1, 0)


def test_ballot_commitment_is_order_independent_and_duplicate_resistant():
    a = {"signer_one_id": "one-a", "choice": "yes", "signature": "sig-a"}
    b = {"signer_one_id": "one-b", "choice": "no", "signature": "sig-b"}
    left = ballot_set_commitment("proposal-1", [a, b])
    right = ballot_set_commitment("proposal-1", [b, a])
    assert left == right
    assert verify_ballot_set_commitment("proposal-1", [b, a], left)
    with pytest.raises(ConsensusTimeError):
        ballot_set_commitment("proposal-1", [a, a])


def test_governance_snapshot_commitment_detects_missing_or_changed_bundles():
    a = {"proposal": {"proposal_id": "a"}, "state": "discussion", "ballots": []}
    b = {"proposal": {"proposal_id": "b"}, "state": "voting", "ballots": []}
    commitment = governance_state_commitment([a, b])
    assert verify_governance_state_commitment([b, a], commitment)
    with pytest.raises(ConsensusTimeError):
        verify_governance_state_commitment([a], commitment)
