import asyncio

import pytest

from ocw_node.treasury_ledger import LedgerError, Posting, TreasuryLedger, wallet_account_id
from ocw_node.treasury_persistence import PersistenceError
from ocw_node.reward_engine import (
    INITIATIVE_REWARD_ATOMIC,
    VOTE_REWARD_ATOMIC,
    ONERewardEngine,
    RewardEligibilityPolicy,
)


DIGEST = "sha256:" + "a" * 64
IDENTITY_DIGEST = "sha256:" + "b" * 64


def setup_reward_engine(tmp_path=None, reserve_atomic="30000", accepted=True):
    policy = RewardEligibilityPolicy(
        lambda payload: accepted and payload.get("authorization_proof") == "proof:valid"
    )
    ledger = TreasuryLedger(
        storage_path=(tmp_path / "treasury.jsonl") if tmp_path else None,
        reward_eligibility_validator=policy.verify_payload,
    )
    # Test fixture only: model a previously accounted transfer into the
    # restricted Reward Reserve. Production funding arrives through fee routing.
    ledger.fund_genesis(reserve_atomic, event_id="genesis:reward-test")
    ledger._commit(
        "test:seed-reward-reserve", "test.reward.reserve.seeded.v1",
        "test-fixture", "seed-reward-reserve",
        {"amount_atomic": reserve_atomic},
        [
            Posting("REWARD_RESERVE_AVAILABLE", "DEBIT", reserve_atomic),
            Posting("TREASURY_AVAILABLE", "CREDIT", reserve_atomic),
        ],
    )
    return ledger, ONERewardEngine(ledger, policy), policy


def vote_claim(engine, referendum="ref-1", voter="oneid-voter", wallet="wallet-voter"):
    return engine.prepare_vote_reward(
        referendum_id=referendum, voter_one_id=voter, destination_wallet=wallet,
        eligibility_proof_digest=DIGEST, identity_binding_digest=IDENTITY_DIGEST,
        authorization_proof="proof:valid",
    )


def test_confirmed_vote_pays_exactly_one_one_from_reward_reserve():
    ledger, engine, _ = setup_reward_engine(reserve_atomic="500")
    event = vote_claim(engine)
    assert event["payload"]["amount_atomic"] == VOTE_REWARD_ATOMIC == "100"
    assert engine.apply_bft_committed_claim(event, 0, 1)
    assert ledger.balance(wallet_account_id("wallet-voter")) == 100
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 400
    assert ledger.balance("TREASURY_AVAILABLE") == 0


def test_one_reward_per_one_id_per_referendum_but_separate_referenda_are_distinct():
    ledger, engine, _ = setup_reward_engine(reserve_atomic="1000")
    first = vote_claim(engine, referendum="ref-1", voter="oneid-A")
    assert engine.apply_bft_committed_claim(first, 0, 1)
    assert engine.apply_bft_committed_claim(first, 0, 2) is False
    assert ledger.balance(wallet_account_id("wallet-voter")) == 100
    next_referendum = vote_claim(engine, referendum="ref-2", voter="oneid-A")
    assert engine.apply_bft_committed_claim(next_referendum, 0, 3)
    another_voter = vote_claim(engine, referendum="ref-1", voter="oneid-B", wallet="wallet-B")
    assert engine.apply_bft_committed_claim(another_voter, 0, 4)
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 700


def test_vote_reward_rejects_invalid_governance_proof():
    ledger, engine, _ = setup_reward_engine(accepted=False)
    with pytest.raises(LedgerError, match="REWARD_ELIGIBILITY_INVALID"):
        vote_claim(engine)
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 30000


def test_vote_reward_cannot_bypass_bft_finality():
    ledger, engine, _ = setup_reward_engine()
    event = vote_claim(engine)
    with pytest.raises(LedgerError, match="REWARD_CLAIM_REQUIRES_BFT_FINALITY"):
        ledger.process_event(event)
    assert ledger.balance(wallet_account_id("wallet-voter")) == 0


def test_vote_reward_is_not_paid_when_reward_reserve_is_insufficient():
    ledger, engine, _ = setup_reward_engine(reserve_atomic="99")
    event = vote_claim(engine)
    with pytest.raises(LedgerError, match="INSUFFICIENT_AVAILABLE_BALANCE"):
        engine.apply_bft_committed_claim(event, 0, 1)
    assert ledger.balance(wallet_account_id("wallet-voter")) == 0
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 99


def test_accepted_initiative_pays_100_one_to_original_author():
    ledger, engine, _ = setup_reward_engine(reserve_atomic="10000")
    event = engine.prepare_initiative_reward(
        initiative_id="initiative-1", original_author_one_id="oneid-author",
        destination_wallet="wallet-author", eligibility_proof_digest=DIGEST,
        identity_binding_digest=IDENTITY_DIGEST, authorization_proof="proof:valid",
    )
    assert event["payload"]["amount_atomic"] == INITIATIVE_REWARD_ATOMIC == "10000"
    assert engine.apply_bft_committed_claim(event, 0, 1)
    assert ledger.balance(wallet_account_id("wallet-author")) == 10000
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 0


def test_initiative_with_registered_coauthors_requires_adopted_split_rule():
    ledger, engine, _ = setup_reward_engine(reserve_atomic="10000")
    with pytest.raises(LedgerError, match="INITIATIVE_COAUTHOR_ALLOCATION_POLICY_REQUIRED"):
        engine.prepare_initiative_reward(
            initiative_id="initiative-coauthored", original_author_one_id="oneid-author",
            destination_wallet="wallet-author", eligibility_proof_digest=DIGEST,
            identity_binding_digest=IDENTITY_DIGEST, authorization_proof="proof:valid",
            registered_coauthor_one_ids=["oneid-coauthor"],
        )
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 10000


def test_claim_retry_after_snapshot_restore_does_not_pay_twice(tmp_path):
    from ocw_node.treasury_snapshot import read_snapshot, restore_snapshot_state

    ledger, engine, policy = setup_reward_engine(reserve_atomic="500")
    event = vote_claim(engine)
    engine.apply_bft_committed_claim(event, 0, 1)
    snapshot_path = tmp_path / "reward.snapshot.json"
    ledger.create_snapshot(snapshot_path, {"test": "certificate"})
    document = read_snapshot(snapshot_path)
    restored = TreasuryLedger(reward_eligibility_validator=policy.verify_payload)
    restore_snapshot_state(restored, document)
    restored_engine = ONERewardEngine(restored, policy)
    before = restored.balances()
    assert restored_engine.apply_bft_committed_claim(event, 0, 2) is False
    assert restored.balances() == before


def test_durable_recovery_reverifies_reward_claim_and_restores_duplicate_guard(tmp_path):
    ledger, engine, policy = setup_reward_engine(tmp_path, reserve_atomic="500")
    event = vote_claim(engine)
    engine.apply_bft_committed_claim(event, 0, 1)
    recovered = TreasuryLedger(
        storage_path=tmp_path / "treasury.jsonl",
        reward_eligibility_validator=policy.verify_payload,
    )
    recovered_engine = ONERewardEngine(recovered, policy)
    assert recovered.balance(wallet_account_id("wallet-voter")) == 100
    assert recovered.balance("REWARD_RESERVE_AVAILABLE") == 400
    assert recovered_engine.apply_bft_committed_claim(event, 0, 2) is False


def test_bft_validation_uses_reward_eligibility_verifier_before_commit():
    from ocw_node.bft import value_digest

    ledger, engine, _ = setup_reward_engine()
    event = vote_claim(engine)
    command = {
        "operation": "treasury.ledger_event",
        "event_type": event["event_type"],
        "payload": event["payload"],
        "idempotency_key": event["idempotency_key"],
    }
    digest = value_digest(command)
    assert ledger.validate_consensus_command(2, 7, command, digest)
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 30000
    assert ledger.apply_consensus_command(2, 7, command, digest)
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 29900

def test_journal_recovery_rejects_reward_claim_with_non_policy_amount(tmp_path):
    ledger, engine, policy = setup_reward_engine(tmp_path, reserve_atomic="500")
    event = vote_claim(engine)
    bad_payload = dict(event["payload"])
    bad_payload["amount_atomic"] = "101"
    ledger._commit(
        "bft:0:1", "economy.reward.claimed.v1", "reward",
        event["idempotency_key"], bad_payload,
        [
            Posting(wallet_account_id("wallet-voter"), "DEBIT", "101"),
            Posting("REWARD_RESERVE_AVAILABLE", "CREDIT", "101"),
        ],
    )
    with pytest.raises(PersistenceError, match="JOURNAL_REWARD_CLAIM_RULE_INVALID"):
        TreasuryLedger(
            storage_path=tmp_path / "treasury.jsonl",
            reward_eligibility_validator=policy.verify_payload,
        )
