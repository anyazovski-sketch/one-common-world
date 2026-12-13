from collections import deque

import pytest

from ocw_node.bft import BFTError, BFTStateMachine, value_digest
from ocw_node.commit_sync import CommitCertificateStore
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.treasury_ledger import TreasuryLedger
from ocw_node.treasury_persistence import PersistenceError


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
    return members, keys, nodes, ledgers


def _command():
    return {
        "operation": "treasury.ledger_event",
        "event_type": "treasury.genesis.funded.v1",
        "payload": {"amount_atomic": "10000"},
        "idempotency_key": "fault-test-genesis",
    }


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
            for outbound in node.receive(message):
                queue.append((recipient, outbound))
        steps += 1
        assert steps < 1000, "BFT message exchange did not converge"


def test_minority_network_partition_cannot_finalize_treasury_event(tmp_path):
    _members, _keys, nodes, ledgers = _cluster(tmp_path)
    initial = [("v0", nodes["v0"].propose(0, _command()))]
    allowed_partition = {"v0", "v1"}
    queue = deque((sender, message) for sender, messages in initial for message in messages)

    while queue:
        sender, message = queue.popleft()
        for recipient in allowed_partition - {sender}:
            for outbound in nodes[recipient].receive(message):
                queue.append((recipient, outbound))

    # Two of four validators are below the configured 3-of-4 commit quorum.
    assert all(nodes[name]._state(0)["committed_hash"] is None for name in nodes)
    assert all(not ledger.journal for ledger in ledgers.values())
    assert all(ledger.available_atomic == 0 for ledger in ledgers.values())


def test_invalid_signature_is_rejected_without_treasury_side_effects(tmp_path):
    _members, _keys, nodes, ledgers = _cluster(tmp_path)
    message = nodes["v0"].propose(0, _command())[0]
    forged = dict(message)
    replacement_prefix = "A" if forged["signature"][0] != "A" else "B"
    forged["signature"] = replacement_prefix + forged["signature"][1:]

    with pytest.raises(BFTError, match="signature"):
        nodes["v1"].receive(forged)

    assert all(not ledger.journal for ledger in ledgers.values())
    assert all(nodes[name]._state(0)["committed_hash"] is None for name in nodes)


def test_duplicate_and_reordered_finalized_messages_do_not_double_apply(tmp_path):
    _members, _keys, nodes, ledgers = _cluster(tmp_path)
    _deliver(nodes, [("v0", nodes["v0"].propose(0, _command()))])

    assert {ledger.available_atomic for ledger in ledgers.values()} == {10000}
    assert {len(ledger.journal) for ledger in ledgers.values()} == {1}

    # Replay every persisted message in reverse order, twice, after finality.
    replay = []
    for node in nodes.values():
        for kind in ("PROPOSE", "PREPARE", "COMMIT"):
            replay.extend(node._messages(0, 0, kind))
    for message in reversed(replay):
        for node in nodes.values():
            if node.validator_id != message["sender"]:
                node.receive(message)
                node.receive(message)

    assert {ledger.available_atomic for ledger in ledgers.values()} == {10000}
    assert {len(ledger.journal) for ledger in ledgers.values()} == {1}
    assert len({ledger.last_hash for ledger in ledgers.values()}) == 1
    assert all(ledger.verify_hash_chain() for ledger in ledgers.values())


def test_archived_commit_is_replayed_after_crash_before_ledger_append(tmp_path):
    members, keys, nodes, ledgers = _cluster(tmp_path)
    # Model the crash window on v0: BFT reaches finality, but its application
    # callback is unavailable before the Treasury journal append.
    nodes["v0"].commit_handler = None
    _deliver(nodes, [("v0", nodes["v0"].propose(0, _command()))])

    assert nodes["v0"]._state(0)["committed_hash"] is not None
    assert not ledgers["v0"].journal

    archive_path = tmp_path / "v0-certificates.sqlite"
    archive = CommitCertificateStore(
        archive_path, nodes["v0"], registry=object(),
        command_handler=lambda epoch, height, value, digest:
            ledgers["v0"].apply_consensus_command(epoch, height, value, digest),
    )
    certificate = archive.build_local(0)
    assert archive.store(certificate) is True
    assert not ledgers["v0"].journal

    # Restart with a freshly recovered Ledger and BFT engine using the same
    # durable journal and BFT database, then replay the archived certificate.
    recovered_ledger = TreasuryLedger(
        storage_path=tmp_path / "v0-treasury.jsonl"
    )
    restarted_engine = BFTStateMachine(
        "v0", keys["v0"], members, tmp_path / "v0-bft.sqlite"
    )
    restarted_archive = CommitCertificateStore(
        archive_path, restarted_engine, registry=object(),
        command_handler=lambda epoch, height, value, digest:
            recovered_ledger.apply_consensus_command(epoch, height, value, digest),
    )

    assert restarted_archive.recover_after_restart() == 1
    assert recovered_ledger.available_atomic == 10000
    assert len(recovered_ledger.journal) == 1
    assert recovered_ledger.verify_hash_chain()

    # A second recovery is a no-op: no duplicate balance or journal entry.
    assert restarted_archive.recover_after_restart() == 0
    assert recovered_ledger.available_atomic == 10000
    assert len(recovered_ledger.journal) == 1


def test_torn_treasury_journal_fails_closed_during_recovery(tmp_path):
    journal_path = tmp_path / "damaged-treasury.jsonl"
    ledger = TreasuryLedger(storage_path=journal_path)
    ledger.fund_genesis("10000", event_id="fault-test-genesis")
    with journal_path.open("ab") as stream:
        stream.write(b'{"truncated":')

    with pytest.raises(PersistenceError):
        TreasuryLedger(storage_path=journal_path)
