from collections import deque

import pytest

from ocw_node.bft import BFTStateMachine
from ocw_node.commit_sync import CommitCertificateStore
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.treasury_recovery import TreasuryRecoveryError, recover_treasury_journal


def _cluster(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(0, {name: key.public_key() for name, key in keys.items()}, 1)
    nodes = {
        name: BFTStateMachine(name, key, members, tmp_path / f"{name}-bft.sqlite")
        for name, key in keys.items()
    }
    return keys, members, nodes


def _deliver(nodes, initial):
    queue = deque((sender, message) for sender, messages in initial for message in messages)
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient, node in nodes.items():
            if recipient == sender:
                continue
            for outbound in node.receive(message):
                queue.append((recipient, outbound))
        steps += 1
        assert steps < 1000


def _certified_history(tmp_path):
    keys, members, nodes = _cluster(tmp_path)
    commands = [
        {"operation": "treasury.ledger_event", "event_type": "treasury.genesis.funded.v1",
         "payload": {"amount_atomic": "50000"}, "idempotency_key": "recovery-genesis"},
        {"operation": "treasury.ledger_event", "event_type": "treasury.reservation.created.v1",
         "payload": {"reservation_id": "r1", "award_id": "a1",
                     "beneficiary_one_id": "oneid-r1", "destination_wallet": "wallet-r1",
                     "amount_atomic": "12000"}, "idempotency_key": "recovery-reserve"},
    ]
    for height, command in enumerate(commands):
        _deliver(nodes, [("v0", nodes["v0"].propose(height, command))])
    archive = CommitCertificateStore(tmp_path / "certs.sqlite", nodes["v0"])
    certificates = [archive.build_local(0), archive.build_local(1)]
    return members, certificates


def test_rebuilds_corrupt_journal_from_full_certified_bft_history(tmp_path):
    members, certificates = _certified_history(tmp_path)
    journal = tmp_path / "treasury.jsonl"
    journal.write_bytes(b'{"corrupt":true}\n')
    result = recover_treasury_journal(
        journal, ledger_id="ocw:treasury:one", certificates=certificates,
        validator_sets={0: members},
        rollback_anchor_verifier=lambda epoch, height, digest:
            (epoch, height, digest) == (0, 1, certificates[-1]["value_hash"]),
        recovery_id="case-001",
    )
    assert result["status"] == "recovered"
    assert result["treasury_events"] == 2
    assert result["sequence"] == 2
    assert (tmp_path / "treasury.jsonl.evidence.case-001").read_bytes() == b'{"corrupt":true}\n'
    from ocw_node.treasury_ledger import TreasuryLedger
    recovered = TreasuryLedger(storage_path=journal)
    assert recovered.available_atomic == 38000
    assert recovered.reserved_atomic == 12000
    assert recovered.verify_persistence_integrity()


def test_rejects_missing_external_rollback_anchor_without_touching_source(tmp_path):
    members, certificates = _certified_history(tmp_path)
    journal = tmp_path / "treasury.jsonl"
    original = b'broken journal\n'
    journal.write_bytes(original)
    with pytest.raises(TreasuryRecoveryError, match="ROLLBACK_ANCHOR"):
        recover_treasury_journal(
            journal, ledger_id="ocw:treasury:one", certificates=certificates,
            validator_sets={0: members}, rollback_anchor_verifier=None,
            recovery_id="case-002",
        )
    assert journal.read_bytes() == original
    assert not (tmp_path / "treasury.jsonl.evidence.case-002").exists()


def test_rejects_tampered_certificate_before_staging_or_publication(tmp_path):
    members, certificates = _certified_history(tmp_path)
    journal = tmp_path / "treasury.jsonl"
    original = b'broken journal\n'
    journal.write_bytes(original)
    tampered = [dict(item) for item in certificates]
    tampered[0] = dict(tampered[0])
    tampered[0]["value_hash"] = "sha256:" + "0" * 64
    with pytest.raises(TreasuryRecoveryError, match="BFT_CERTIFICATE_REJECTED"):
        recover_treasury_journal(
            journal, ledger_id="ocw:treasury:one", certificates=tampered,
            validator_sets={0: members},
            rollback_anchor_verifier=lambda *_: True, recovery_id="case-003",
        )
    assert journal.read_bytes() == original
    assert not (tmp_path / "treasury.jsonl.evidence.case-003").exists()


def test_rejects_missing_or_reordered_bft_history(tmp_path):
    members, certificates = _certified_history(tmp_path)
    journal = tmp_path / "treasury.jsonl"
    journal.write_bytes(b'broken journal\n')
    with pytest.raises(TreasuryRecoveryError, match="GAP_OR_REORDER"):
        recover_treasury_journal(
            journal, ledger_id="ocw:treasury:one",
            certificates=[certificates[1]], validator_sets={0: members},
            rollback_anchor_verifier=lambda *_: True, recovery_id="case-004",
        )
    assert journal.read_bytes() == b'broken journal\n'


def test_preserves_original_if_evidence_destination_already_exists(tmp_path):
    members, certificates = _certified_history(tmp_path)
    journal = tmp_path / "treasury.jsonl"
    original = b'broken journal\n'
    journal.write_bytes(original)
    evidence = tmp_path / "treasury.jsonl.evidence.case-005"
    evidence.write_bytes(b"existing evidence")
    with pytest.raises(TreasuryRecoveryError, match="EVIDENCE_ALREADY_EXISTS"):
        recover_treasury_journal(
            journal, ledger_id="ocw:treasury:one", certificates=certificates,
            validator_sets={0: members}, rollback_anchor_verifier=lambda *_: True,
            recovery_id="case-005",
        )
    assert journal.read_bytes() == original
    assert evidence.read_bytes() == b"existing evidence"
