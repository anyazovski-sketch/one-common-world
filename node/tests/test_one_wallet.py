import asyncio
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ocw_node.treasury_ledger import LedgerError, TreasuryLedger, wallet_account_id
from ocw_node.one_wallet import (
    ONEWalletEngine, WalletAuthorizationPolicy, calculate_transfer_fee,
)


def setup_wallets(tmp_path=None):
    sender_key = Ed25519PrivateKey.generate()
    recipient_key = Ed25519PrivateKey.generate()
    records = {
        "wallet-sender": {
            "one_id": "oneid-human",
            "public_key": sender_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
        },
        "wallet-recipient": {
            "one_id": "oneid-agent",
            "public_key": recipient_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
        },
    }
    policy = WalletAuthorizationPolicy(lambda wallet: records[wallet])
    ledger = TreasuryLedger(
        storage_path=(tmp_path / "treasury.jsonl") if tmp_path else None,
        wallet_transfer_validator=policy.verify_payload,
        wallet_deposit_validator=lambda payload: payload.get("proof_digest") == "sha256:" + "d" * 64)
    engine = ONEWalletEngine(ledger, policy)
    deposit = {
        "event_id": "wallet-deposit:deposit-1",
        "event_type": "economy.wallet.deposit.settled.v1",
        "idempotency_key": "deposit-1",
        "payload": {
            "deposit_id": "deposit-1", "wallet_id": "wallet-sender",
            "one_id": "oneid-human", "amount_atomic": "100000",
            "settlement_reference": "external-settlement-001",
            "proof_digest": "sha256:" + "d" * 64,
        },
    }
    engine.apply_bft_committed_deposit(deposit, 0, 1)
    return ledger, engine, sender_key, records


def signed_transfer(engine, sender_key, *, tx="tx-1", amount="10000", nonce=1,
                    recipient="wallet-recipient", recipient_one_id="oneid-agent"):
    args = {
        "transaction_id": tx, "sender_wallet": "wallet-sender",
        "recipient_wallet": recipient, "sender_one_id": "oneid-human",
        "recipient_one_id": recipient_one_id, "amount_atomic": amount,
        "nonce": nonce, "fee_parameter_version": "ONE-FEE-0.1.2",
    }
    message = engine.authorization_policy.signing_message(args)
    signature = sender_key.sign(message)
    return engine.prepare_transfer(**{key: value for key, value in args.items()
                                      if key != "fee_parameter_version"},
                                   signature=signature)


def test_fee_formula_and_odd_atomic_remainder():
    assert calculate_transfer_fee("10000") == {
        "fixed_fee_atomic": "1", "percentage_fee_atomic": "50",
        "total_fee_atomic": "51", "treasury_share_atomic": "26",
        "reward_reserve_share_atomic": "25",
    }
    assert calculate_transfer_fee("1")["total_fee_atomic"] == "2"


def test_wallet_transfer_settles_atomically_and_routes_fee(tmp_path):
    ledger, engine, key, _ = setup_wallets(tmp_path)
    event = signed_transfer(engine, key)
    assert engine.apply_bft_committed_transfer(event, 0, 2)
    assert engine.balance_atomic("wallet-sender") == 89949
    assert engine.balance_atomic("wallet-recipient") == 10000
    assert ledger.balance("TREASURY_AVAILABLE") == 26
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 25
    assert (engine.balance_atomic("wallet-sender") + engine.balance_atomic("wallet-recipient")
            + ledger.balance("TREASURY_AVAILABLE") + ledger.balance("REWARD_RESERVE_AVAILABLE")) == 100000
    assert ledger.verify_hash_chain()


def test_duplicate_transfer_is_idempotent_and_charged_once():
    ledger, engine, key, _ = setup_wallets()
    event = signed_transfer(engine, key)
    assert engine.apply_bft_committed_transfer(event, 0, 2) is True
    assert engine.apply_bft_committed_transfer(event, 0, 3) is False
    assert engine.balance_atomic("wallet-sender") == 89949
    assert ledger.balance("TREASURY_AVAILABLE") == 26


def test_nonce_replay_across_different_transaction_is_rejected():
    ledger, engine, key, _ = setup_wallets()
    first = signed_transfer(engine, key, tx="tx-1", nonce=1)
    engine.apply_bft_committed_transfer(first, 0, 2)
    second = signed_transfer(engine, key, tx="tx-2", nonce=1)
    with pytest.raises(LedgerError, match="WALLET_NONCE_REPLAY"):
        engine.apply_bft_committed_transfer(second, 0, 3)


def test_tampered_signature_or_wallet_identity_is_rejected():
    ledger, engine, key, records = setup_wallets()
    event = signed_transfer(engine, key)
    bad = {**event, "payload": {**event["payload"], "amount_atomic": "20000"}}
    with pytest.raises(LedgerError):
        engine.apply_bft_committed_transfer(bad, 0, 2)
    with pytest.raises(LedgerError, match="WALLET_SIGNATURE_INVALID"):
        signed_transfer(engine, key, tx="tx-wrong", recipient_one_id="oneid-human")


def test_insufficient_balance_rejects_without_partial_fee_or_transfer():
    ledger, engine, key, _ = setup_wallets()
    event = signed_transfer(engine, key, amount="100000")
    with pytest.raises(LedgerError, match="INSUFFICIENT_AVAILABLE_BALANCE"):
        engine.apply_bft_committed_transfer(event, 0, 2)
    assert ledger.balance(wallet_account_id("wallet-sender")) == 100000
    assert ledger.balance(wallet_account_id("wallet-recipient")) == 0
    assert ledger.balance("TREASURY_AVAILABLE") == 0
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 0


def test_snapshot_state_preserves_dynamic_wallet_balances(tmp_path):
    from ocw_node.treasury_snapshot import read_snapshot
    ledger, engine, key, _ = setup_wallets(tmp_path)
    event = signed_transfer(engine, key)
    engine.apply_bft_committed_transfer(event, 0, 2)
    # Snapshot writer requires a non-empty certificate; the test verifies the serialized state.
    path = tmp_path / "snapshot.json"
    ledger.create_snapshot(path, {"test": "certificate"})
    document = read_snapshot(path)
    assert document["state"]["balances"][wallet_account_id("wallet-sender")] == "89949"
    assert document["state"]["balances"]["REWARD_RESERVE_AVAILABLE"] == "25"


def test_bft_submission_does_not_mutate_balance_before_finality():
    ledger, engine, key, _ = setup_wallets()
    event = signed_transfer(engine, key)
    calls = []
    async def submitter(event_type, payload, idempotency_key, height):
        calls.append((event_type, payload, idempotency_key, height))
        return {"submitted": True}
    async def run():
        return await engine.submit_transfer(
            submitter=submitter, height=9, transaction_id="tx-submit",
            sender_wallet="wallet-sender", recipient_wallet="wallet-recipient",
            sender_one_id="oneid-human", recipient_one_id="oneid-agent",
            amount_atomic="10000", nonce=1, signature=key.sign(
                engine.authorization_policy.signing_message({
                    "transaction_id":"tx-submit","sender_wallet":"wallet-sender",
                    "recipient_wallet":"wallet-recipient","sender_one_id":"oneid-human",
                    "recipient_one_id":"oneid-agent","amount_atomic":"10000",
                    "nonce":1,"fee_parameter_version":"ONE-FEE-0.1.2"})))
    result = asyncio.run(run())
    assert result["submitted"] is True and calls[0][3] == 9
    assert engine.balance_atomic("wallet-sender") == 100000

def test_wallet_transfer_state_recovers_from_durable_journal(tmp_path):
    ledger, engine, key, records = setup_wallets(tmp_path)
    event = signed_transfer(engine, key)
    engine.apply_bft_committed_transfer(event, 0, 2)
    recovered = TreasuryLedger(
        storage_path=tmp_path / "treasury.jsonl",
        wallet_transfer_validator=engine.authorization_policy.verify_payload,
        wallet_deposit_validator=lambda payload: payload.get("proof_digest") == "sha256:" + "d" * 64)
    assert recovered.balance(wallet_account_id("wallet-sender")) == 89949
    assert recovered.balance(wallet_account_id("wallet-recipient")) == 10000
    assert recovered.balance("TREASURY_AVAILABLE") == 26
    assert recovered.balance("REWARD_RESERVE_AVAILABLE") == 25
    assert recovered._wallet_nonces["wallet-sender"] == 1
    assert recovered.verify_hash_chain()


def test_deposit_requires_external_settlement_proof(tmp_path):
    ledger, engine, key, _ = setup_wallets(tmp_path)
    bad = {
        "event_id": "wallet-deposit:deposit-bad",
        "event_type": "economy.wallet.deposit.settled.v1",
        "idempotency_key": "deposit-bad",
        "payload": {
            "deposit_id": "deposit-bad", "wallet_id": "wallet-sender",
            "one_id": "oneid-human", "amount_atomic": "10",
            "settlement_reference": "not-final", "proof_digest": "sha256:" + "0" * 64,
        },
    }
    with pytest.raises(LedgerError, match="WALLET_DEPOSIT_PROOF_INVALID"):
        engine.apply_bft_committed_deposit(bad, 0, 2)
    assert engine.balance_atomic("wallet-sender") == 100000

def test_wallet_transfer_is_validated_and_applied_as_bft_command():
    from ocw_node.bft import value_digest
    ledger, engine, key, _ = setup_wallets()
    event = signed_transfer(engine, key)
    command = {
        "operation": "treasury.ledger_event",
        "event_type": event["event_type"],
        "payload": event["payload"],
        "idempotency_key": event["idempotency_key"],
    }
    digest = value_digest(command)
    assert ledger.validate_consensus_command(3, 12, command, digest)
    assert engine.balance_atomic("wallet-sender") == 100000
    assert ledger.apply_consensus_command(3, 12, command, digest)
    assert engine.balance_atomic("wallet-sender") == 89949
    assert ledger._consensus_positions["3"] == 12

def test_transaction_retry_remains_idempotent_after_snapshot_restore(tmp_path):
    from ocw_node.treasury_snapshot import restore_snapshot_state, read_snapshot
    ledger, engine, key, _ = setup_wallets(tmp_path)
    event = signed_transfer(engine, key)
    engine.apply_bft_committed_transfer(event, 0, 2)
    snapshot_path = tmp_path / "wallet-state.snapshot.json"
    ledger.create_snapshot(snapshot_path, {"test": "certificate"})
    document = read_snapshot(snapshot_path)
    restored = TreasuryLedger(
        wallet_transfer_validator=engine.authorization_policy.verify_payload,
        wallet_deposit_validator=lambda payload: payload.get("proof_digest") == "sha256:" + "d" * 64)
    restore_snapshot_state(restored, document)
    restored_engine = ONEWalletEngine(restored, engine.authorization_policy)
    before = restored.balances()
    assert restored_engine.apply_bft_committed_transfer(event, 0, 3) is False
    assert restored.balances() == before
    assert restored._wallet_transactions["tx-1"]

def test_wallet_event_cannot_bypass_bft_finality_with_local_event_id():
    ledger, engine, key, _ = setup_wallets()
    event = signed_transfer(engine, key)
    with pytest.raises(LedgerError, match="WALLET_TRANSFER_REQUIRES_BFT_FINALITY"):
        ledger.process_event(event)
    assert engine.balance_atomic("wallet-sender") == 100000
