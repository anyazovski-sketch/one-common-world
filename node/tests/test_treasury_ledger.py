import pytest

from ocw_node.treasury_ledger import LedgerError, Posting, TreasuryLedger, parse_atomic


def funded(amount="10000"):
    ledger = TreasuryLedger()
    ledger.fund_genesis(amount, event_id="genesis-1")
    return ledger


def reserve(ledger, amount="6000"):
    ledger.reserve(
        reservation_id="res-1", award_id="award-1",
        beneficiary_one_id="oneid-beneficiary", destination_wallet="wallet-A",
        amount_atomic=amount, event_id="reserve-1", idempotency_key="reserve-key-1",
    )


def test_atomic_amounts_are_integer_strings_only():
    assert parse_atomic("100") == 100
    for invalid in ("1.0", "01", "-1", 1, 1.0, "0.1"):
        with pytest.raises(LedgerError):
            parse_atomic(invalid)


def test_genesis_double_entry_and_balances():
    ledger = funded("10000")
    assert ledger.available_atomic == 10000
    assert ledger.balance("TREASURY_OPENING_EQUITY") == 10000
    assert all(
        sum(int(p.amount_atomic) for p in entry.postings if p.side == side)
        == sum(int(p.amount_atomic) for p in entry.postings if p.side != side)
        for entry in ledger.journal for side in ("DEBIT",)
    )


def test_reservation_reclassifies_without_changing_total_assets():
    ledger = funded()
    reserve(ledger)
    assert ledger.available_atomic == 4000
    assert ledger.reserved_atomic == 6000
    assert ledger.available_atomic + ledger.reserved_atomic == 10000


def test_over_reservation_and_double_spend_are_rejected_atomically():
    ledger = funded()
    with pytest.raises(LedgerError, match="INSUFFICIENT_AVAILABLE_BALANCE"):
        ledger.reserve("too-much", "award", "oneid", "wallet-A", "10001",
                       "event-too-much", "key-too-much")
    assert ledger.available_atomic == 10000
    assert ledger.reserved_atomic == 0
    assert len(ledger.journal) == 1


def test_partial_payment_then_release_preserves_reservation_equation():
    ledger = funded()
    reserve(ledger)
    ledger.authorize_payment("pay-1", "res-1", "2000", "wallet-A", "auth-digest")
    assert ledger.settle_payment("pay-1", "2000", "wallet-A", "settle-1",
                                 "settle-key-1", "chain-tx-1")
    assert ledger.release("res-1", "4000", "milestone-expired",
                          "release-1", "release-key-1")
    assert ledger.reserved_atomic == 0
    assert ledger.available_atomic == 8000
    assert ledger.balance("TREASURY_SETTLEMENT_OUTFLOW") == 2000


def test_recipient_substitution_is_rejected():
    ledger = funded()
    reserve(ledger)
    with pytest.raises(LedgerError, match="RECIPIENT_MISMATCH"):
        ledger.authorize_payment("pay-1", "res-1", "1000", "wallet-ATTACKER", "auth")
    assert ledger.reserved_atomic == 6000


def test_settlement_amount_cannot_be_changed_after_authorization():
    ledger = funded()
    reserve(ledger)
    ledger.authorize_payment("pay-1", "res-1", "1000", "wallet-A", "auth")
    with pytest.raises(LedgerError, match="AUTHORIZATION_INVALID"):
        ledger.settle_payment("pay-1", "1001", "wallet-A", "settle-1",
                              "settle-key", "chain-tx")
    assert ledger.reserved_atomic == 6000


def test_payment_cannot_settle_twice():
    ledger = funded()
    reserve(ledger)
    ledger.authorize_payment("pay-1", "res-1", "1000", "wallet-A", "auth")
    assert ledger.settle_payment("pay-1", "1000", "wallet-A", "settle-1",
                                 "settle-key", "chain-tx")
    assert not ledger.settle_payment("pay-1", "1000", "wallet-A", "settle-1",
                                     "settle-key", "chain-tx")
    assert ledger.balance("TREASURY_SETTLEMENT_OUTFLOW") == 1000


def test_idempotency_key_cannot_be_reused_for_different_event():
    ledger = funded()
    with pytest.raises(LedgerError, match="IDEMPOTENCY_DUPLICATE"):
        ledger._commit("different-event", "treasury.genesis.funded.v1", "genesis",
                       "genesis:opening", {"amount_atomic":"10000"}, [
            Posting("TREASURY_AVAILABLE", "DEBIT", "10000"),
            Posting("TREASURY_OPENING_EQUITY", "CREDIT", "10000"),
        ])
    assert len(ledger.journal) == 1


def test_unbalanced_journal_is_rejected_without_state_change():
    ledger = funded()
    with pytest.raises(LedgerError, match="JOURNAL_UNBALANCED"):
        ledger._commit("bad", "treasury.test.v1", "test", "bad-key", {}, [
            Posting("TREASURY_AVAILABLE", "DEBIT", "1"),
            Posting("TREASURY_OPENING_EQUITY", "CREDIT", "2"),
        ])
    assert len(ledger.journal) == 1
    assert ledger.available_atomic == 10000


def test_hash_chain_verifies_and_detects_tampering():
    ledger = funded()
    reserve(ledger)
    assert ledger.verify_hash_chain()
    entry = ledger._journal[0]
    object.__setattr__(entry, "payload", {"amount_atomic":"99999"})
    assert not ledger.verify_hash_chain()


def test_event_handler_accepts_registered_genesis_event():
    ledger = TreasuryLedger()
    assert ledger.process_event({
        "event_id":"g-1", "event_type":"treasury.genesis.funded.v1",
        "idempotency_key":"g-key", "payload":{"amount_atomic":"250"},
    })
    assert ledger.available_atomic == 250


def test_concurrent_reservations_never_overdraw_available_balance():
    from concurrent.futures import ThreadPoolExecutor

    ledger = funded("5000")

    def attempt(index):
        try:
            return ledger.reserve(
                reservation_id=f"parallel-{index}", award_id=f"award-{index}",
                beneficiary_one_id=f"oneid-{index}", destination_wallet=f"wallet-{index}",
                amount_atomic="1000", event_id=f"parallel-event-{index}",
                idempotency_key=f"parallel-key-{index}",
            )
        except LedgerError:
            return False

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(attempt, range(12)))

    assert sum(results) == 5
    assert ledger.available_atomic == 0
    assert ledger.reserved_atomic == 5000
    assert len(ledger.journal) == 6
    assert ledger.verify_hash_chain()


def test_event_replay_is_idempotent_and_does_not_append():
    ledger = TreasuryLedger()
    event = {
        "event_id": "genesis-replay",
        "event_type": "treasury.genesis.funded.v1",
        "idempotency_key": "genesis-replay-key",
        "payload": {"amount_atomic": "500"},
    }
    assert ledger.process_event(event)
    before_hash = ledger.last_hash
    assert not ledger.process_event(event)
    assert ledger.available_atomic == 500
    assert len(ledger.journal) == 1
    assert ledger.last_hash == before_hash


def test_replayed_event_id_with_changed_payload_is_rejected():
    ledger = TreasuryLedger()
    first = {
        "event_id": "genesis-replay",
        "event_type": "treasury.genesis.funded.v1",
        "idempotency_key": "same-key",
        "payload": {"amount_atomic": "500"},
    }
    ledger.process_event(first)
    changed = {**first, "payload": {"amount_atomic": "900"}}
    with pytest.raises(LedgerError, match="IDEMPOTENCY_DUPLICATE"):
        ledger.process_event(changed)
    assert ledger.available_atomic == 500
    assert len(ledger.journal) == 1


def test_hash_chain_detects_modified_posting_and_hash():
    ledger = funded()
    assert ledger.verify_hash_chain()
    entry = ledger._journal[0]
    object.__setattr__(entry, "event_hash", "sha256:" + "f" * 64)
    assert not ledger.verify_hash_chain()


def test_jcs_hashing_is_deterministic_and_rejects_float_values():
    from ocw_node.treasury_ledger import canonical_bytes

    assert canonical_bytes({"b": 2, "a": 1}) == canonical_bytes({"a": 1, "b": 2})
    with pytest.raises(LedgerError, match="AMOUNT_INVALID"):
        canonical_bytes({"amount": 1.25})


def test_persistence_recovers_balances_reservations_and_payment_state(tmp_path):
    journal_path = tmp_path / "treasury.jsonl"
    ledger = TreasuryLedger(storage_path=journal_path)
    ledger.fund_genesis("10000", event_id="persist-genesis")
    ledger.reserve(
        reservation_id="persist-res", award_id="persist-award",
        beneficiary_one_id="oneid-persist", destination_wallet="wallet-persist",
        amount_atomic="6000", event_id="persist-reserve",
        idempotency_key="persist-reserve-key",
    )
    ledger.authorize_payment(
        "persist-pay", "persist-res", "2000", "wallet-persist", "persist-auth"
    )
    ledger.settle_payment(
        "persist-pay", "2000", "wallet-persist", "persist-settle",
        "persist-settle-key", "persist-chain-tx",
    )

    recovered = TreasuryLedger(storage_path=journal_path)
    assert recovered.available_atomic == 4000
    assert recovered.reserved_atomic == 4000
    assert recovered.balance("TREASURY_SETTLEMENT_OUTFLOW") == 2000
    assert recovered.verify_hash_chain()

    # A settled payment remains settled after restart and cannot be paid twice.
    assert not recovered.settle_payment(
        "persist-pay", "2000", "wallet-persist", "replay-settle",
        "replay-settle-key", "persist-chain-tx",
    )
    assert recovered.reserved_atomic == 4000

    # Remaining unspent reservation can still be released after recovery.
    assert recovered.release(
        "persist-res", "4000", "project-completed", "persist-release",
        "persist-release-key",
    )
    assert recovered.available_atomic == 8000
    assert recovered.reserved_atomic == 0


def test_persistence_rejects_modified_journal_record(tmp_path):
    from ocw_node.treasury_persistence import PersistenceError

    journal_path = tmp_path / "treasury.jsonl"
    ledger = TreasuryLedger(storage_path=journal_path)
    ledger.fund_genesis("10000", event_id="tamper-genesis")
    original = journal_path.read_text()
    journal_path.write_text(original.replace('"10000"', '"90000"', 1))

    with pytest.raises(PersistenceError, match="JOURNAL_HASH_MISMATCH"):
        TreasuryLedger(storage_path=journal_path)


def test_persistence_rejects_truncated_final_record(tmp_path):
    from ocw_node.treasury_persistence import PersistenceError

    journal_path = tmp_path / "treasury.jsonl"
    ledger = TreasuryLedger(storage_path=journal_path)
    ledger.fund_genesis("100", event_id="truncated-genesis")
    with journal_path.open("ab") as stream:
        stream.write(b'{"partial":')

    with pytest.raises(PersistenceError, match="JOURNAL_TRUNCATED"):
        TreasuryLedger(storage_path=journal_path)


def test_persistence_rejects_wrong_ledger_identity(tmp_path):
    from ocw_node.treasury_persistence import PersistenceError

    journal_path = tmp_path / "treasury.jsonl"
    ledger = TreasuryLedger(ledger_id="ledger-A", storage_path=journal_path)
    ledger.fund_genesis("100", event_id="identity-genesis")

    with pytest.raises(PersistenceError, match="JOURNAL_RECORD_SCHEMA_INVALID"):
        TreasuryLedger(ledger_id="ledger-B", storage_path=journal_path)


def test_failed_persistence_does_not_mutate_in_memory_balances(tmp_path):
    from ocw_node.treasury_persistence import TreasuryJournalStore, PersistenceError

    ledger = TreasuryLedger(storage_path=tmp_path / "treasury.jsonl")
    ledger._store = TreasuryJournalStore(tmp_path / "missing" / "journal.jsonl")
    # Force a write failure after validation but before the in-memory commit.
    ledger._store.path = tmp_path / "missing" / "not-created" / "journal.jsonl"
    with pytest.raises(PersistenceError, match="JOURNAL_WRITE_FAILED"):
        ledger.fund_genesis("500", event_id="disk-failure")
    assert ledger.available_atomic == 0
    assert ledger.journal == ()


def test_snapshot_recovers_checkpoint_and_replays_only_journal_suffix(tmp_path):
    journal_path = tmp_path / "treasury.jsonl"
    snapshot_path = tmp_path / "treasury.snapshot.json"
    ledger = TreasuryLedger(storage_path=journal_path)
    ledger.fund_genesis("10000", event_id="snapshot-genesis")
    ledger.reserve(
        reservation_id="snapshot-res", award_id="snapshot-award",
        beneficiary_one_id="oneid-snapshot", destination_wallet="wallet-snapshot",
        amount_atomic="6000", event_id="snapshot-reserve",
        idempotency_key="snapshot-reserve-key",
    )
    certificate = {"epoch": 7, "height": 42, "quorum_certificate": "test-certificate"}
    report = ledger.create_snapshot(snapshot_path, certificate)
    assert report["sequence"] == 2

    ledger.authorize_payment(
        "snapshot-pay", "snapshot-res", "2000", "wallet-snapshot", "snapshot-auth"
    )
    ledger.settle_payment(
        "snapshot-pay", "2000", "wallet-snapshot", "snapshot-settle",
        "snapshot-settle-key", "snapshot-chain-tx",
    )
    ledger.release(
        "snapshot-res", "4000", "completed", "snapshot-release",
        "snapshot-release-key",
    )

    recovered = TreasuryLedger(
        storage_path=journal_path,
        snapshot_path=snapshot_path,
        snapshot_verifier=lambda digest, cert: digest == report["snapshot_hash"]
        and cert == certificate,
    )
    assert recovered.available_atomic == 8000
    assert recovered.reserved_atomic == 0
    assert recovered.balance("TREASURY_SETTLEMENT_OUTFLOW") == 2000
    assert recovered._sequence_base == 2
    assert [entry.sequence for entry in recovered.journal] == [3, 4, 5]
    assert recovered.verify_hash_chain()


def test_snapshot_requires_quorum_certificate_verifier(tmp_path):
    from ocw_node.treasury_snapshot import SnapshotError

    journal_path = tmp_path / "treasury.jsonl"
    snapshot_path = tmp_path / "treasury.snapshot.json"
    ledger = TreasuryLedger(storage_path=journal_path)
    ledger.fund_genesis("100", event_id="snapshot-no-verifier")
    ledger.create_snapshot(snapshot_path, {"certificate": "opaque"})

    with pytest.raises(SnapshotError, match="SNAPSHOT_QUORUM_VERIFIER_REQUIRED"):
        TreasuryLedger(storage_path=journal_path, snapshot_path=snapshot_path)


def test_snapshot_rejects_modified_snapshot_state(tmp_path):
    import json
    from ocw_node.treasury_snapshot import SnapshotError

    journal_path = tmp_path / "treasury.jsonl"
    snapshot_path = tmp_path / "treasury.snapshot.json"
    ledger = TreasuryLedger(storage_path=journal_path)
    ledger.fund_genesis("100", event_id="snapshot-tamper")
    ledger.create_snapshot(snapshot_path, {"certificate": "opaque"})
    document = json.loads(snapshot_path.read_text())
    document["state"]["balances"]["TREASURY_AVAILABLE"] = "999"
    snapshot_path.write_text(json.dumps(document))

    with pytest.raises(SnapshotError, match="SNAPSHOT_STATE_HASH_MISMATCH"):
        TreasuryLedger(storage_path=journal_path, snapshot_path=snapshot_path,
                       snapshot_verifier=lambda digest, cert: True)


def test_snapshot_rejects_certificate_for_another_snapshot(tmp_path):
    from ocw_node.treasury_snapshot import SnapshotError

    journal_path = tmp_path / "treasury.jsonl"
    snapshot_path = tmp_path / "treasury.snapshot.json"
    ledger = TreasuryLedger(storage_path=journal_path)
    ledger.fund_genesis("100", event_id="snapshot-bad-cert")
    ledger.create_snapshot(snapshot_path, {"certificate": "opaque"})

    with pytest.raises(SnapshotError, match="SNAPSHOT_CERTIFICATE_REJECTED"):
        TreasuryLedger(storage_path=journal_path, snapshot_path=snapshot_path,
                       snapshot_verifier=lambda digest, cert: False)


def test_snapshot_rejects_journal_prefix_anchor_mismatch(tmp_path):
    from ocw_node.treasury_snapshot import SnapshotError
    from ocw_node.treasury_persistence import PersistenceError

    journal_path = tmp_path / "treasury.jsonl"
    snapshot_path = tmp_path / "treasury.snapshot.json"
    ledger = TreasuryLedger(storage_path=journal_path)
    ledger.fund_genesis("100", event_id="snapshot-anchor")
    ledger.create_snapshot(snapshot_path, {"certificate": "opaque"})
    with journal_path.open("ab") as stream:
        stream.write(b'not-json\\n')

    with pytest.raises(PersistenceError):
        TreasuryLedger(storage_path=journal_path, snapshot_path=snapshot_path,
                       snapshot_verifier=lambda digest, cert: True)


def test_authorized_payment_survives_restart_without_a_snapshot(tmp_path):
    journal_path = tmp_path / "treasury.jsonl"
    ledger = TreasuryLedger(storage_path=journal_path)
    ledger.fund_genesis("10000", event_id="auth-restart-genesis")
    ledger.reserve(
        reservation_id="auth-restart-res", award_id="auth-restart-award",
        beneficiary_one_id="oneid-auth-restart", destination_wallet="wallet-auth-restart",
        amount_atomic="5000", event_id="auth-restart-reserve",
        idempotency_key="auth-restart-reserve-key",
    )
    ledger.authorize_payment(
        "auth-restart-payment", "auth-restart-res", "2000",
        "wallet-auth-restart", "auth-restart-digest",
    )

    recovered = TreasuryLedger(storage_path=journal_path)
    assert recovered._payments["auth-restart-payment"]["status"] == "AUTHORIZED"
    assert recovered.settle_payment(
        "auth-restart-payment", "2000", "wallet-auth-restart",
        "auth-restart-settle", "auth-restart-settle-key", "auth-restart-chain-tx",
    )
    assert recovered.reserved_atomic == 3000


def test_repeated_authorization_is_idempotent_and_settled_payment_cannot_reauthorize(tmp_path):
    journal_path = tmp_path / "treasury.jsonl"
    ledger = TreasuryLedger(storage_path=journal_path)
    ledger.fund_genesis("10000", event_id="auth-idempotent-genesis")
    ledger.reserve(
        reservation_id="auth-idempotent-res", award_id="auth-idempotent-award",
        beneficiary_one_id="oneid-auth-idempotent", destination_wallet="wallet-auth-idempotent",
        amount_atomic="5000", event_id="auth-idempotent-reserve",
        idempotency_key="auth-idempotent-reserve-key",
    )
    ledger.authorize_payment(
        "auth-idempotent-payment", "auth-idempotent-res", "1000",
        "wallet-auth-idempotent", "auth-idempotent-digest",
    )
    journal_length = len(ledger.journal)
    ledger.authorize_payment(
        "auth-idempotent-payment", "auth-idempotent-res", "1000",
        "wallet-auth-idempotent", "auth-idempotent-digest",
    )
    assert len(ledger.journal) == journal_length
    ledger.settle_payment(
        "auth-idempotent-payment", "1000", "wallet-auth-idempotent",
        "auth-idempotent-settle", "auth-idempotent-settle-key", "auth-idempotent-chain-tx",
    )
    with pytest.raises(LedgerError, match="PAYMENT_ALREADY_SETTLED"):
        ledger.authorize_payment(
            "auth-idempotent-payment", "auth-idempotent-res", "1000",
            "wallet-auth-idempotent", "auth-idempotent-digest",
        )
