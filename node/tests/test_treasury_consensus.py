from collections import deque

import pytest

from ocw_node.bft import BFTError, BFTStateMachine, value_digest
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.treasury_ledger import TreasuryLedger


def _cluster(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(0, {name: key.public_key() for name, key in keys.items()}, 1)
    ledgers = {
        name: TreasuryLedger(storage_path=tmp_path / f"{name}-treasury.jsonl")
        for name in keys
    }
    nodes = {}
    for name, key in keys.items():
        ledger = ledgers[name]
        node = BFTStateMachine(name, key, members, tmp_path / f"{name}-bft.sqlite")

        def validate_at(height, value, ledger=ledger):
            if value.get("operation") == "treasury.ledger_event":
                ledger.validate_consensus_command(
                    members.epoch, height, value, value_digest(value)
                )

        def apply_commit(height, value, digest, ledger=ledger):
            if value.get("operation") == "treasury.ledger_event":
                ledger.apply_consensus_command(members.epoch, height, value, digest)

        node.value_validator_at = validate_at
        node.commit_handler = apply_commit
        nodes[name] = node
    return members, nodes, ledgers


def _deliver(nodes, initial):
    queue = deque()
    for sender, messages in initial:
        for message in messages:
            queue.append((sender, message))
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient, node in nodes.items():
            if recipient == sender:
                continue
            outbound = node.receive(message)
            for item in outbound:
                queue.append((recipient, item))
        steps += 1
        assert steps < 1000, "BFT message exchange did not converge"


def _command(event_type, payload, idempotency_key):
    return {
        "operation": "treasury.ledger_event",
        "event_type": event_type,
        "payload": payload,
        "idempotency_key": idempotency_key,
    }


def test_treasury_events_are_validated_and_replicated_by_bft_quorum(tmp_path):
    _members, nodes, ledgers = _cluster(tmp_path)
    genesis = _command(
        "treasury.genesis.funded.v1",
        {"amount_atomic": "100000"},
        "genesis:opening",
    )
    _deliver(nodes, [("v0", nodes["v0"].propose(0, genesis))])

    reserve = _command(
        "treasury.reservation.created.v1",
        {
            "reservation_id": "bft-reservation-1",
            "award_id": "bft-award-1",
            "beneficiary_one_id": "oneid-bft-beneficiary",
            "destination_wallet": "wallet-bft-beneficiary",
            "amount_atomic": "25000",
        },
        "bft-reservation-key-1",
    )
    _deliver(nodes, [("v0", nodes["v0"].propose(1, reserve))])

    expected_hashes = {ledger.last_hash for ledger in ledgers.values()}
    assert len(expected_hashes) == 1
    assert {ledger.available_atomic for ledger in ledgers.values()} == {75000}
    assert {ledger.reserved_atomic for ledger in ledgers.values()} == {25000}
    assert {len(ledger.journal) for ledger in ledgers.values()} == {2}
    assert all(ledger.verify_hash_chain() for ledger in ledgers.values())


def test_treasury_invalid_financial_command_is_rejected_before_prepare(tmp_path):
    _members, nodes, ledgers = _cluster(tmp_path)
    invalid = _command(
        "treasury.reservation.created.v1",
        {
            "reservation_id": "overspend",
            "award_id": "overspend-award",
            "beneficiary_one_id": "oneid-over",
            "destination_wallet": "wallet-over",
            "amount_atomic": "1",
        },
        "overspend-key",
    )
    with pytest.raises(BFTError, match="application value rejected before PREPARE"):
        nodes["v0"].propose(0, invalid)
    assert all(not ledger.journal for ledger in ledgers.values())
    assert nodes["v0"]._messages(0, 0, "PREPARE") == []


def test_treasury_consensus_command_digest_and_position_are_bound(tmp_path):
    _members, _nodes, ledgers = _cluster(tmp_path)
    ledger = ledgers["v0"]
    command = _command(
        "treasury.genesis.funded.v1",
        {"amount_atomic": "500"},
        "genesis:opening",
    )
    digest = value_digest(command)
    with pytest.raises(Exception, match="CONSENSUS_COMMAND_HASH_MISMATCH"):
        ledger.validate_consensus_command(0, 4, command, "0" * 64)

    assert ledger.apply_consensus_command(0, 4, command, digest) is True
    assert ledger.available_atomic == 500
    assert ledger.journal[0].event_id == "bft:0:4"
    assert ledger.apply_consensus_command(0, 4, command, digest) is False
    assert len(ledger.journal) == 1
