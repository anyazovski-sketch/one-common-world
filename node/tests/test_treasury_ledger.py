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
