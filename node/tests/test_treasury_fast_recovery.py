from collections import deque

import pytest

from ocw_node.bft import BFTStateMachine, value_digest
from ocw_node.commit_sync import CommitCertificateStore
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.treasury_fast_recovery import recover_treasury_from_snapshot
from ocw_node.treasury_ledger import TreasuryLedger
from ocw_node.treasury_recovery import TreasuryRecoveryError
from ocw_node.treasury_persistence import PersistenceError
from ocw_node.treasury_snapshot import read_snapshot


def _deliver(nodes, initial):
    queue = deque((sender, message) for sender, messages in initial for message in messages)
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient, node in nodes.items():
            if recipient != sender:
                queue.extend((recipient, outgoing) for outgoing in node.receive(message))
        steps += 1
        assert steps < 1000


def _snapshot_and_suffix(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(0, {name: key.public_key() for name, key in keys.items()}, 1)
    nodes = {
        name: BFTStateMachine(name, key, members, tmp_path / f"{name}-bft.sqlite")
        for name, key in keys.items()
    }
    ledger = TreasuryLedger(storage_path=tmp_path / "source-ledger.jsonl")
    commands = [
        {"operation": "treasury.ledger_event", "event_type": "treasury.genesis.funded.v1",
         "payload": {"amount_atomic": "50000"}, "idempotency_key": "fast-genesis"},
        {"operation": "treasury.ledger_event", "event_type": "treasury.reservation.created.v1",
         "payload": {"reservation_id": "fast-r1", "award_id": "fast-a1",
                     "beneficiary_one_id": "oneid-fast", "destination_wallet": "wallet-fast",
                     "amount_atomic": "12000"}, "idempotency_key": "fast-reserve"},
    ]
    for height, command in enumerate(commands):
        _deliver(nodes, [("v0", nodes["v0"].propose(height, command))])
        ledger.apply_consensus_command(0, height, command, value_digest(command))

    snapshot_path = tmp_path / "source.snapshot.json"
    report = ledger.create_snapshot(snapshot_path, {"pending": "certificate"})
    checkpoint_command = {
        "operation": "treasury.snapshot.checkpoint",
        "ledger_id": report["ledger_id"],
        "sequence": report["sequence"],
        "last_hash": report["last_hash"],
        "state_hash": report["state_hash"],
        "snapshot_hash": report["snapshot_hash"],
    }
    _deliver(nodes, [("v0", nodes["v0"].propose(2, checkpoint_command))])
    archive = CommitCertificateStore(tmp_path / "certificates.sqlite", nodes["v0"])
    checkpoint_certificate = archive.build_local(2)
    ledger.create_snapshot(snapshot_path, checkpoint_certificate)
    snapshot_document = read_snapshot(snapshot_path)

    suffix_command = {
        "operation": "treasury.ledger_event",
        "event_type": "treasury.reservation.released.v1",
        "payload": {"reservation_id": "fast-r1", "amount_atomic": "2000", "reason": "fast recovery test"},
        "idempotency_key": "fast-release",
    }
    _deliver(nodes, [("v0", nodes["v0"].propose(3, suffix_command))])
    suffix_certificate = archive.build_local(3)
    return members, snapshot_document, suffix_certificate


def test_fast_recovery_restores_snapshot_and_replays_only_certified_suffix(tmp_path):
    members, snapshot, suffix = _snapshot_and_suffix(tmp_path)
    damaged = tmp_path / "damaged-ledger.jsonl"
    damaged.write_bytes(b"corrupt legacy journal\n")
    target_snapshot = tmp_path / "recovered.snapshot.json"
    result = recover_treasury_from_snapshot(
        damaged, target_snapshot, ledger_id="ocw:treasury:one",
        snapshot_document=snapshot, suffix_certificates=[suffix],
        validator_sets={0: members},
        rollback_anchor_verifier=lambda epoch, height, digest:
            (epoch, height, digest) == (0, 3, suffix["value_hash"]),
        recovery_id="fast-001",
    )
    assert result["status"] == "recovered"
    assert result["mode"] == "snapshot_plus_certified_suffix"
    assert result["snapshot_sequence"] == 2
    assert result["treasury_events_replayed"] == 1
    assert result["journal_suffix_records"] == 1
    assert (tmp_path / "damaged-ledger.jsonl.evidence.fast-001").read_bytes() == b"corrupt legacy journal\n"

    recovered = TreasuryLedger(
        ledger_id="ocw:treasury:one", storage_path=damaged,
        snapshot_path=target_snapshot,
        snapshot_verifier=lambda digest, cert:
            digest == snapshot["snapshot_hash"] and cert == snapshot["certificate"],
    )
    assert recovered.available_atomic == 40000
    assert recovered.reserved_atomic == 10000
    assert recovered._sequence_base == 2
    assert len(recovered.journal) == 1
    assert recovered.journal[0].sequence == 3
    assert recovered.verify_hash_chain()
    assert recovered.verify_persistence_integrity()


def test_fast_recovery_rejects_bad_snapshot_certificate_and_preserves_journal(tmp_path):
    members, snapshot, suffix = _snapshot_and_suffix(tmp_path)
    damaged = tmp_path / "damaged.jsonl"
    original = b"corrupt\n"
    damaged.write_bytes(original)
    tampered = dict(snapshot)
    tampered["state"] = dict(snapshot["state"])
    tampered["state"]["balances"] = dict(snapshot["state"]["balances"])
    tampered["state"]["balances"]["TREASURY_AVAILABLE"] = "999999"
    with pytest.raises(TreasuryRecoveryError, match="SNAPSHOT_VERIFICATION_FAILED"):
        recover_treasury_from_snapshot(
            damaged, tmp_path / "recovered.snapshot.json",
            ledger_id="ocw:treasury:one", snapshot_document=tampered,
            suffix_certificates=[suffix], validator_sets={0: members},
            rollback_anchor_verifier=lambda *_: True, recovery_id="fast-002",
        )
    assert damaged.read_bytes() == original
    assert not (tmp_path / "damaged.jsonl.evidence.fast-002").exists()


def test_fast_recovery_rejects_suffix_gap_and_rollback_anchor_failure(tmp_path):
    members, snapshot, suffix = _snapshot_and_suffix(tmp_path)
    damaged = tmp_path / "damaged.jsonl"
    damaged.write_bytes(b"corrupt\n")
    gap = dict(suffix)
    gap["height"] = suffix["height"] + 1
    with pytest.raises(TreasuryRecoveryError, match="BFT_CERTIFICATE_REJECTED|CERTIFIED_SUFFIX"):
        recover_treasury_from_snapshot(
            damaged, tmp_path / "snapshot.json", ledger_id="ocw:treasury:one",
            snapshot_document=snapshot, suffix_certificates=[gap],
            validator_sets={0: members}, rollback_anchor_verifier=lambda *_: True,
            recovery_id="fast-003",
        )
    with pytest.raises(TreasuryRecoveryError, match="ROLLBACK_ANCHOR_REJECTED"):
        recover_treasury_from_snapshot(
            damaged, tmp_path / "snapshot.json", ledger_id="ocw:treasury:one",
            snapshot_document=snapshot, suffix_certificates=[suffix],
            validator_sets={0: members}, rollback_anchor_verifier=lambda *_: False,
            recovery_id="fast-004",
        )
    assert damaged.read_bytes() == b"corrupt\n"


def test_compacted_journal_requires_its_snapshot_and_matching_anchor_manifest(tmp_path):
    members, snapshot, suffix = _snapshot_and_suffix(tmp_path)
    damaged = tmp_path / "damaged.jsonl"
    damaged.write_bytes(b"damaged\n")
    snapshot_path = tmp_path / "snapshot.json"
    recover_treasury_from_snapshot(
        damaged, snapshot_path, ledger_id="ocw:treasury:one",
        snapshot_document=snapshot, suffix_certificates=[suffix],
        validator_sets={0: members}, rollback_anchor_verifier=lambda *_: True,
        recovery_id="fast-anchor-001",
    )
    anchor_path = tmp_path / "damaged.jsonl.snapshot-anchor"
    assert anchor_path.is_file()
    snapshot_path.unlink()
    with pytest.raises(PersistenceError, match="COMPACTED_JOURNAL_SNAPSHOT_MISSING"):
        TreasuryLedger(
            ledger_id="ocw:treasury:one", storage_path=damaged,
            snapshot_path=snapshot_path, snapshot_verifier=lambda *_: True,
        )
