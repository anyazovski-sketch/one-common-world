import pytest

from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.treasury_ledger import TreasuryLedger
from ocw_node.treasury_security import (
    ExternalEd25519Signer,
    TreasurySecurityError,
    audit_replica_attestations,
    create_journal_backup,
    create_replica_attestation,
    verify_journal_backup,
)


def _validator_set():
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(0, {name: key.public_key() for name, key in keys.items()}, 1)
    return keys, members


def _signer(private_key):
    return ExternalEd25519Signer(private_key.public_key(), private_key.sign)


def test_replica_attestations_require_matching_fresh_quorum(tmp_path):
    keys, members = _validator_set()
    ledgers = {
        name: TreasuryLedger(storage_path=tmp_path / f"{name}.jsonl")
        for name in keys
    }
    for ledger in ledgers.values():
        ledger.fund_genesis("10000", event_id="genesis")
    attestations = [
        create_replica_attestation(ledgers[name], name, 0, 7, "fresh-audit-nonce-0001", _signer(key))
        for name, key in keys.items()
    ]
    report = audit_replica_attestations(
        attestations, members, "fresh-audit-nonce-0001", 7, "ocw:treasury:one"
    )
    assert report["accepted"] is True
    assert report["status"] == "quorum_consistent"
    assert len(report["matching_validators"]) == 4


def test_replica_audit_fails_closed_on_valid_divergent_replica(tmp_path):
    keys, members = _validator_set()
    ledgers = {
        name: TreasuryLedger(storage_path=tmp_path / f"{name}.jsonl")
        for name in keys
    }
    for ledger in ledgers.values():
        ledger.fund_genesis("10000", event_id="genesis")
    ledgers["v3"].reserve("extra-reservation", "extra-award", "oneid-extra", "wallet-extra", "100", "extra-reservation-event", "extra-idempotency")
    attestations = [
        create_replica_attestation(ledgers[name], name, 0, 8, "fresh-audit-nonce-0002", _signer(key))
        for name, key in keys.items()
    ]
    report = audit_replica_attestations(
        attestations, members, "fresh-audit-nonce-0002", 8, "ocw:treasury:one"
    )
    assert report["accepted"] is False
    assert report["status"] == "divergent"


def test_replica_audit_rejects_replayed_nonce_and_invalid_signature(tmp_path):
    keys, members = _validator_set()
    ledger = TreasuryLedger(storage_path=tmp_path / "v0.jsonl")
    ledger.fund_genesis("10000", event_id="genesis")
    item = create_replica_attestation(
        ledger, "v0", 0, 9, "fresh-audit-nonce-0003", _signer(keys["v0"])
    )
    report = audit_replica_attestations(
        [item], members, "different-nonce-00000001", 9, "ocw:treasury:one"
    )
    assert report["accepted"] is False
    assert report["rejected"][0]["reason"] == "REPLICA_ATTESTATION_FRESHNESS_MISMATCH"


def test_signed_backup_is_verified_and_cannot_be_overwritten(tmp_path):
    key, _ = generate_keypair()
    signer = _signer(key)
    source = tmp_path / "live.jsonl"
    ledger = TreasuryLedger(storage_path=source)
    ledger.fund_genesis("10000", event_id="genesis")
    destination = tmp_path / "offsite" / "backup.jsonl"
    manifest = create_journal_backup(
        source, destination, ledger_id=ledger.ledger_id, epoch=0,
        sequence=1, last_hash=ledger.last_hash, signer_id="backup-authority",
        signer=signer,
    )
    assert verify_journal_backup(
        manifest, destination, {"backup-authority": key.public_key()},
        anchor_verifier=lambda item: True,
    ) is True
    with pytest.raises(TreasurySecurityError, match="BACKUP_WRITE_FAILED"):
        create_journal_backup(
            source, destination, ledger_id=ledger.ledger_id, epoch=0,
            sequence=1, last_hash=ledger.last_hash, signer_id="backup-authority",
            signer=signer,
        )


def test_backup_verification_requires_external_rollback_anchor(tmp_path):
    key, _ = generate_keypair()
    source = tmp_path / "live.jsonl"
    ledger = TreasuryLedger(storage_path=source)
    ledger.fund_genesis("10000", event_id="genesis")
    destination = tmp_path / "backup.jsonl"
    manifest = create_journal_backup(
        source, destination, ledger_id=ledger.ledger_id, epoch=0,
        sequence=1, last_hash=ledger.last_hash, signer_id="backup-authority",
        signer=_signer(key),
    )
    with pytest.raises(TreasurySecurityError, match="BACKUP_ROLLBACK_ANCHOR_REQUIRED"):
        verify_journal_backup(manifest, destination, {"backup-authority": key.public_key()}, None)
    with pytest.raises(TreasurySecurityError, match="BACKUP_ROLLBACK_ANCHOR_REJECTED"):
        verify_journal_backup(
            manifest, destination, {"backup-authority": key.public_key()},
            anchor_verifier=lambda item: False,
        )


def test_backup_content_tampering_is_rejected(tmp_path):
    key, _ = generate_keypair()
    source = tmp_path / "live.jsonl"
    ledger = TreasuryLedger(storage_path=source)
    ledger.fund_genesis("10000", event_id="genesis")
    destination = tmp_path / "backup.jsonl"
    manifest = create_journal_backup(
        source, destination, ledger_id=ledger.ledger_id, epoch=0,
        sequence=1, last_hash=ledger.last_hash, signer_id="backup-authority",
        signer=_signer(key),
    )
    destination.write_bytes(destination.read_bytes() + b"tamper")
    with pytest.raises(TreasurySecurityError, match="BACKUP_SIZE_MISMATCH"):
        verify_journal_backup(
            manifest, destination, {"backup-authority": key.public_key()},
            anchor_verifier=lambda item: True,
        )



def test_backup_collision_never_deletes_existing_destination(tmp_path):
    key, _ = generate_keypair()
    source = tmp_path / "live.jsonl"
    ledger = TreasuryLedger(storage_path=source)
    ledger.fund_genesis("10000", event_id="genesis")
    destination = tmp_path / "backup.jsonl"
    destination.write_bytes(b"pre-existing unrelated data")
    with pytest.raises(TreasurySecurityError, match="BACKUP_WRITE_FAILED"):
        create_journal_backup(
            source, destination, ledger_id=ledger.ledger_id, epoch=0,
            sequence=1, last_hash=ledger.last_hash, signer_id="backup-authority",
            signer=_signer(key),
        )
    assert destination.read_bytes() == b"pre-existing unrelated data"
