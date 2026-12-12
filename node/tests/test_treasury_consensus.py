from collections import deque

import pytest

from ocw_node.bft import BFTError, BFTObserverContext, BFTStateMachine, value_digest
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


def test_p2p_treasury_submission_finalizes_and_replicates_across_nodes(tmp_path):
    import asyncio

    from ocw_node.distributed_one_id import SQLiteRegistry
    from ocw_node.p2p import P2PNode, node_id_for_key

    async def scenario():
        keys = {f"unused-{i}": generate_keypair()[0] for i in range(4)}
        # Validator IDs are the authenticated P2P node IDs used by the peer map.
        validator_keys = {node_id_for_key(key.public_key()): key for key in keys.values()}
        observer_key, _ = generate_keypair()
        observer_id = node_id_for_key(observer_key.public_key())
        members = ValidatorSet(
            0, {name: key.public_key() for name, key in validator_keys.items()}, 1
        )
        nodes = {}
        ledgers = {}
        addresses = {}
        for validator_id, key in validator_keys.items():
            trusted = {
                node_id: peer_key.public_key()
                for node_id, peer_key in validator_keys.items()
                if node_id != validator_id
            }
            trusted[observer_id] = observer_key.public_key()
            ledger = TreasuryLedger(storage_path=tmp_path / f"{validator_id}-ledger.jsonl")
            engine = BFTStateMachine(
                validator_id, key, members, tmp_path / f"{validator_id}-bft.sqlite"
            )
            node = P2PNode(
                key, trusted,
                SQLiteRegistry(tmp_path / f"{validator_id}-registry.sqlite"),
                tmp_path / f"{validator_id}-p2p.sqlite",
                consensus_engine=engine,
                treasury_ledger=ledger,
                treasury_snapshot_anchor_verifier=lambda ledger_id, epoch, height, digest: True,
            )
            host, port = await node.start("127.0.0.1", 0)
            nodes[validator_id] = node
            ledgers[validator_id] = ledger
            addresses[validator_id] = (host, port)

        for validator_id, node in nodes.items():
            node.consensus_peers = {
                peer_id: address for peer_id, address in addresses.items()
                if peer_id != validator_id
            }

        leader_id = nodes[next(iter(nodes))].consensus_engine.leader(0)
        await nodes[leader_id].submit_treasury_event(
            "treasury.genesis.funded.v1",
            {"amount_atomic": "90000"},
            "genesis:opening",
            0,
        )
        # A non-leader submits the next command; the request is forwarded to the leader.
        sender_id = next(item for item in nodes if item != leader_id)
        await nodes[sender_id].submit_treasury_event(
            "treasury.reservation.created.v1",
            {
                "reservation_id": "p2p-reservation",
                "award_id": "p2p-award",
                "beneficiary_one_id": "oneid-p2p",
                "destination_wallet": "wallet-p2p",
                "amount_atomic": "30000",
            },
            "p2p-reservation-key",
            1,
        )
        assert {ledger.available_atomic for ledger in ledgers.values()} == {60000}
        assert {ledger.reserved_atomic for ledger in ledgers.values()} == {30000}
        assert len({ledger.last_hash for ledger in ledgers.values()}) == 1
        assert all(ledger.verify_hash_chain() for ledger in ledgers.values())

        # The BFT quorum certifies the exact snapshot commitment at the current Ledger state.
        snapshot_path = tmp_path / "treasury.snapshot.json"
        snapshot_report = ledgers[leader_id].create_snapshot(
            snapshot_path, {"pending": "certificate-not-yet-issued"}
        )
        snapshot_certificate = await nodes[leader_id].submit_treasury_snapshot_checkpoint(
            snapshot_report, 2
        )
        final_report = ledgers[leader_id].create_snapshot(snapshot_path, snapshot_certificate)
        assert final_report["snapshot_hash"] == snapshot_report["snapshot_hash"]
        recovered = TreasuryLedger(
            storage_path=tmp_path / f"{leader_id}-ledger.jsonl",
            snapshot_path=snapshot_path,
            snapshot_verifier=nodes[leader_id].verify_treasury_snapshot_certificate,
        )
        assert recovered.available_atomic == 60000
        assert recovered.reserved_atomic == 30000
        assert recovered.last_hash == ledgers[leader_id].last_hash

        # A non-validator catches up from quorum-certified commit records only.
        observer_ledger = TreasuryLedger(storage_path=tmp_path / "observer-ledger.jsonl")
        observer_engine = BFTObserverContext(members, tmp_path / "observer-bft.sqlite")
        observer = P2PNode(
            observer_key,
            {node_id: key.public_key() for node_id, key in validator_keys.items()},
            SQLiteRegistry(tmp_path / "observer-registry.sqlite"),
            tmp_path / "observer-p2p.sqlite",
            consensus_engine=observer_engine,
            treasury_ledger=observer_ledger,
            treasury_snapshot_anchor_verifier=lambda ledger_id, epoch, height, digest: True,
        )
        synced = await observer.synchronize_from_peer(
            leader_id, addresses[leader_id][0], addresses[leader_id][1]
        )
        assert synced == 2
        assert observer_ledger.available_atomic == 60000
        assert observer_ledger.reserved_atomic == 30000
        assert observer_ledger.last_hash == next(iter(ledgers.values())).last_hash

        for node in nodes.values():
            await node.close()

    asyncio.run(scenario())


def test_treasury_rejects_out_of_order_consensus_positions(tmp_path):
    _members, _nodes, ledgers = _cluster(tmp_path)
    ledger = ledgers["v0"]
    genesis = _command(
        "treasury.genesis.funded.v1",
        {"amount_atomic": "1000"},
        "genesis:opening",
    )
    ledger.apply_consensus_command(2, 8, genesis, value_digest(genesis))
    reserve = _command(
        "treasury.reservation.created.v1",
        {
            "reservation_id": "late-reservation",
            "award_id": "late-award",
            "beneficiary_one_id": "oneid-late",
            "destination_wallet": "wallet-late",
            "amount_atomic": "100",
        },
        "late-reservation-key",
    )
    with pytest.raises(Exception, match="CONSENSUS_POSITION_NOT_MONOTONIC"):
        ledger.validate_consensus_command(2, 7, reserve, value_digest(reserve))
