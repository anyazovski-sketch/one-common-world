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


CREATOR_ONE_ID = "oneid-original-creator"
CREATOR_CERT_DIGEST = "sha256:" + "c" * 64
CREATOR_IDENTITY_DIGEST = "sha256:" + "d" * 64


def setup_creator_reward_engine(tmp_path=None, reserve_atomic="10000000000000"):
    policy = RewardEligibilityPolicy(
        lambda payload: False,
        creator_verifier=lambda payload: (
            payload.get("beneficiary_one_id") == CREATOR_ONE_ID
            and payload.get("eligibility_proof_digest") == CREATOR_CERT_DIGEST
            and payload.get("source_id") == "one-common-world:mainnet-creator-reward:v1"
        ),
    )
    ledger = TreasuryLedger(
        storage_path=(tmp_path / "creator-treasury.jsonl") if tmp_path else None,
        reward_eligibility_validator=policy.verify_payload,
    )
    ledger.fund_genesis(reserve_atomic, event_id="genesis:creator-reward-test")
    ledger._commit(
        "test:seed-creator-reward-reserve", "test.reward.reserve.seeded.v1",
        "test-fixture", "seed-creator-reward-reserve",
        {"amount_atomic": reserve_atomic},
        [
            Posting("REWARD_RESERVE_AVAILABLE", "DEBIT", reserve_atomic),
            Posting("TREASURY_AVAILABLE", "CREDIT", reserve_atomic),
        ],
    )
    return ledger, ONERewardEngine(ledger, policy), policy


def creator_claim(engine, beneficiary=CREATOR_ONE_ID, certificate_digest=CREATOR_CERT_DIGEST):
    return engine.prepare_creator_reward(
        original_creator_one_id=beneficiary,
        destination_wallet="wallet-original-creator",
        mainnet_activation_certificate_digest=certificate_digest,
        identity_binding_digest=CREATOR_IDENTITY_DIGEST,
        authorization_proof="genesis-one-id-wallet-binding:verified",
    )


def test_creator_reward_pays_one_hundred_billion_one_only_after_bft_commit():
    ledger, engine, _ = setup_creator_reward_engine()
    event = creator_claim(engine)
    assert event["event_type"] == "economy.reward.claimed.v1"
    assert event["payload"]["reward_type"] == "ORIGINAL_CREATOR_MAINNET"
    assert event["payload"]["amount_atomic"] == "10000000000000"
    assert engine.apply_bft_committed_claim(event, 0, 1)
    assert ledger.balance(wallet_account_id("wallet-original-creator")) == 10000000000000
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 0
    assert ledger.balance("TREASURY_AVAILABLE") == 0


def test_creator_reward_is_globally_one_time_even_if_activation_is_replayed():
    ledger, engine, _ = setup_creator_reward_engine(reserve_atomic="20000000000000")
    event = creator_claim(engine)
    assert engine.apply_bft_committed_claim(event, 0, 1)
    before = ledger.balances()
    assert engine.apply_bft_committed_claim(event, 0, 2) is False
    assert ledger.balances() == before
    # The global creator entitlement is not keyed by claimant ONE ID.
    altered = dict(event["payload"])
    altered["beneficiary_one_id"] = "oneid-impostor"
    altered["claim_id"] = event["payload"]["claim_id"]
    altered_event = {**event, "payload": altered}
    with pytest.raises(LedgerError, match="REWARD_CLAIM_CONFLICT|REWARD_ELIGIBILITY_INVALID"):
        engine.apply_bft_committed_claim(altered_event, 0, 3)
    assert ledger.balances() == before


def test_creator_reward_rejects_unverified_mainnet_activation():
    ledger, engine, _ = setup_creator_reward_engine()
    with pytest.raises(LedgerError, match="REWARD_ELIGIBILITY_INVALID"):
        creator_claim(engine, certificate_digest="sha256:" + "e" * 64)
    assert ledger.balance(wallet_account_id("wallet-original-creator")) == 0


def test_creator_reward_waits_for_sufficient_reward_reserve():
    ledger, engine, _ = setup_creator_reward_engine(reserve_atomic="9999999999999")
    event = creator_claim(engine)
    with pytest.raises(LedgerError, match="INSUFFICIENT_AVAILABLE_BALANCE"):
        engine.apply_bft_committed_claim(event, 0, 1)
    assert ledger.balance(wallet_account_id("wallet-original-creator")) == 0
    assert ledger.balance("REWARD_RESERVE_AVAILABLE") == 9999999999999


def test_creator_reward_duplicate_guard_survives_durable_restart(tmp_path):
    ledger, engine, policy = setup_creator_reward_engine(tmp_path, reserve_atomic="20000000000000")
    event = creator_claim(engine)
    assert engine.apply_bft_committed_claim(event, 0, 1)
    recovered = TreasuryLedger(
        storage_path=tmp_path / "creator-treasury.jsonl",
        reward_eligibility_validator=policy.verify_payload,
    )
    recovered_engine = ONERewardEngine(recovered, policy)
    before = recovered.balances()
    assert recovered_engine.apply_bft_committed_claim(event, 0, 2) is False
    assert recovered.balances() == before


def test_creator_reward_duplicate_guard_survives_snapshot_restore(tmp_path):
    from ocw_node.treasury_snapshot import read_snapshot, restore_snapshot_state

    ledger, engine, policy = setup_creator_reward_engine(reserve_atomic="20000000000000")
    event = creator_claim(engine)
    assert engine.apply_bft_committed_claim(event, 0, 1)
    snapshot_path = tmp_path / "creator-reward.snapshot.json"
    ledger.create_snapshot(snapshot_path, {"test": "certificate"})
    restored = TreasuryLedger(reward_eligibility_validator=policy.verify_payload)
    restore_snapshot_state(restored, read_snapshot(snapshot_path))
    restored_engine = ONERewardEngine(restored, policy)
    before = restored.balances()
    assert restored_engine.apply_bft_committed_claim(event, 0, 2) is False
    assert restored.balances() == before
