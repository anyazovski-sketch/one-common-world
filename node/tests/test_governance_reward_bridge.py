import asyncio
import hashlib

from ocw_node.bft import value_digest
from ocw_node.governance_reward_bridge import GovernanceRewardBridge
from ocw_node.treasury_ledger import canonical_bytes


class FakeLedger:
    def __init__(self, verifier):
        self.reward_eligibility_validator = verifier
        self._reward_claims = {}

    def process_event(self, event):
        return True

    def _reward_scope_key(self, payload):
        return hashlib.sha256(canonical_bytes({
            "reward_type": payload["reward_type"],
            "source_id": payload["source_id"],
            "beneficiary_one_id": payload["beneficiary_one_id"],
        })).hexdigest()


class FakeDecisionLedger:
    def __init__(self):
        self.records = {}

    def get(self, proposal_id):
        return self.records.get(proposal_id)

    def export_finalized(self, limit=100, offset=0):
        rows = list(self.records.values())
        return rows[offset:offset + limit]


class FakeCertificateStore:
    def __init__(self, engine):
        self.engine = engine
        self.certificates = {}

    def export_range(self, height, limit):
        return [self.certificates[(self.engine.members.epoch, height)]] if (
            self.engine.members.epoch, height) in self.certificates else []

    def verify(self, certificate):
        return True

    def next_missing_height(self):
        return max([height for epoch, height in self.certificates if epoch == self.engine.members.epoch] or [-1]) + 1


class FakeEngine:
    is_validator = True
    validator_id = "validator-a"

    class Members:
        epoch = 0

    members = Members()

    def leader(self, view):
        return self.validator_id

    def _state(self, height):
        return {"view": 0}


class FakeGovernanceStore:
    def __init__(self, bundles):
        self.bundles = bundles

    def export_proposals(self, limit=100, offset=0):
        return self.bundles[offset:offset + limit]


class FakeNode:
    def __init__(self, bridge, governance, decisions, ledger):
        self.consensus_engine = FakeEngine()
        self.certificate_store = FakeCertificateStore(self.consensus_engine)
        self.decision_ledger = decisions
        self.governance_store = governance
        self.treasury_ledger = ledger
        self.bootstrap_ready = True
        self.validator_retired = False
        self.submitted_rewards = []
        self.fail_decision_submission = False
        self.bridge = bridge

    async def submit_governance_decision(self, proposal_id, height):
        if self.fail_decision_submission:
            raise RuntimeError("decision not finalized")
        bundle = next(x for x in self.governance_store.bundles
                      if x["proposal"]["proposal_id"] == proposal_id)
        command = {"operation": "governance.decision", "proposal_bundle": bundle}
        digest = value_digest(command)
        record = {
            "proposal_id": proposal_id, "epoch": 0, "height": height,
            "command_hash": digest, "bundle": bundle,
        }
        self.decision_ledger.records[proposal_id] = record
        self.certificate_store.certificates[(0, height)] = {
            "epoch": 0, "height": height, "value_hash": digest, "value": command,
        }
        return {"submitted": True}

    async def submit_treasury_event(self, event_type, payload, idempotency_key, height):
        self.submitted_rewards.append({
            "event_type": event_type, "payload": dict(payload),
            "idempotency_key": idempotency_key, "height": height,
        })
        return {"submitted": True}


def bundle(kind="referendum", state="accepted", coauthors=None):
    proposal_id = "proposal-1"
    proposal_payload = {}
    if kind == "initiative":
        proposal_payload["registered_coauthor_one_ids"] = coauthors or []
    proposal = {
        "proposal_id": proposal_id, "kind": kind, "signer_one_id": "oneid-author",
        "payload": proposal_payload,
    }
    ballots = [{
        "proposal_id": proposal_id, "signer_one_id": "oneid-voter",
        "choice": "yes", "signature": "signed-ballot",
    }] if kind == "referendum" else []
    decision = {"proposal_id": proposal_id, "state": state}
    return {
        "proposal": proposal, "state": state, "ballots": ballots,
        "decision": decision, "electorate_snapshot": ["oneid-author", "oneid-voter"],
    }


def setup_bridge(tmp_path, proposal_bundle):
    governance = FakeGovernanceStore([proposal_bundle])
    decisions = FakeDecisionLedger()
    provider = lambda one_id: {
        "wallet_id": "wallet-" + one_id,
        "identity_binding_digest": "sha256:" + "b" * 64,
        "authorization_proof": "signed-wallet-binding",
    }
    verifier = lambda binding: (
        binding["wallet_id"] == "wallet-" + binding["one_id"]
        and binding["authorization_proof"] == "signed-wallet-binding"
    )
    bridge = GovernanceRewardBridge(
        tmp_path / "bridge.sqlite", provider, verifier,
        decision_ledger=decisions,
    )
    ledger = FakeLedger(bridge.verify_payload)
    node = FakeNode(bridge, governance, decisions, ledger)
    bridge.bind(
        node=node, decision_ledger=decisions,
        governance_store=governance, treasury_ledger=ledger,
    )
    return bridge, node


def test_closed_referendum_is_bft_submitted_then_vote_reward_is_automatically_queued(tmp_path):
    bridge, node = setup_bridge(tmp_path, bundle("referendum"))
    assert asyncio.run(bridge.run_once()) is True
    assert node.submitted_rewards == []
    assert asyncio.run(bridge.run_once()) is True
    assert len(node.submitted_rewards) == 1
    reward = node.submitted_rewards[0]
    assert reward["event_type"] == "economy.reward.claimed.v1"
    assert reward["payload"]["reward_type"] == "REFERENDUM_VOTE"
    assert reward["payload"]["beneficiary_one_id"] == "oneid-voter"
    assert reward["payload"]["amount_atomic"] == "100"
    assert reward["payload"]["destination_wallet"] == "wallet-oneid-voter"


def test_rejected_referendum_still_rewards_each_confirmed_vote(tmp_path):
    bridge, node = setup_bridge(tmp_path, bundle("referendum", state="rejected"))
    asyncio.run(bridge.run_once())
    asyncio.run(bridge.run_once())
    assert len(node.submitted_rewards) == 1
    assert node.submitted_rewards[0]["payload"]["amount_atomic"] == "100"


def test_accepted_initiative_reward_goes_to_original_registered_author(tmp_path):
    bridge, node = setup_bridge(tmp_path, bundle("initiative", state="accepted"))
    asyncio.run(bridge.run_once())
    asyncio.run(bridge.run_once())
    assert len(node.submitted_rewards) == 1
    payload = node.submitted_rewards[0]["payload"]
    assert payload["reward_type"] == "ACCEPTED_INITIATIVE"
    assert payload["beneficiary_one_id"] == "oneid-author"
    assert payload["beneficiary_role"] == "ORIGINAL_AUTHOR"
    assert payload["amount_atomic"] == "10000"


def test_initiative_with_submission_time_coauthors_is_blocked_without_invented_split(tmp_path):
    bridge, node = setup_bridge(
        tmp_path, bundle("initiative", state="accepted", coauthors=["oneid-coauthor"]))
    asyncio.run(bridge.run_once())
    asyncio.run(bridge.run_once())
    assert node.submitted_rewards == []
    import sqlite3
    with sqlite3.connect(bridge.database) as db:
        row = db.execute(
            "SELECT reason FROM governance_reward_blocked WHERE proposal_id='proposal-1'"
        ).fetchone()
    assert row == ("INITIATIVE_COAUTHOR_ALLOCATION_POLICY_REQUIRED",)


def test_local_closed_tally_does_not_create_reward_if_bft_finalization_fails(tmp_path):
    bridge, node = setup_bridge(tmp_path, bundle("referendum"))
    node.fail_decision_submission = True
    assert asyncio.run(bridge.run_once()) is False
    assert asyncio.run(bridge.run_once()) is False
    assert node.submitted_rewards == []


def test_real_single_validator_p2p_worker_finalizes_referendum_and_pays_reward(tmp_path):
    from ocw_node.bft import BFTStateMachine
    from ocw_node.commit_sync import CommitCertificateStore
    from ocw_node.consensus import ValidatorSet
    from ocw_node.crypto import generate_keypair
    from ocw_node.decision_ledger import ConstitutionalDecisionLedger
    from ocw_node.distributed_one_id import SQLiteRegistry
    from ocw_node.governance import GovernanceStore
    from ocw_node.one_id import create_one_id
    from ocw_node.p2p import P2PNode
    from ocw_node.treasury_ledger import Posting, TreasuryLedger, wallet_account_id

    async def scenario():
        registry = SQLiteRegistry(tmp_path / "registry.sqlite")
        controller, _ = generate_keypair()
        guardian, _ = generate_keypair()
        identity = create_one_id("human", controller, [("guardian", guardian.public_key())], 1)
        registry.register_genesis(identity)
        governance = GovernanceStore(
            tmp_path / "governance.sqlite", registry, allow_legacy_electorate=True)
        proposal = governance.create_proposal(
            identity["one_id"], controller, "referendum", "A real referendum",
            "The P2P reward bridge integration test.", {"question": "Approve?"}, now=1)
        governance.start_voting(proposal["proposal_id"], [identity["one_id"]], now=2)
        governance.cast_vote(proposal["proposal_id"], identity["one_id"], controller, "yes", now=3)
        governance.close_voting(proposal["proposal_id"], now=4)

        validator_key, _ = generate_keypair()
        members = ValidatorSet(0, {"validator-0": validator_key.public_key()}, 0)
        engine = BFTStateMachine(
            "validator-0", validator_key, members, tmp_path / "validator.bft.sqlite")
        decisions = ConstitutionalDecisionLedger(
            tmp_path / "decisions.sqlite", governance)
        certificates = CommitCertificateStore(
            tmp_path / "certificates.sqlite", engine, registry)

        wallet_provider = lambda one_id: {
            "wallet_id": "wallet-" + one_id,
            "identity_binding_digest": "sha256:" + "c" * 64,
            "authorization_proof": "trusted-binding-proof",
        }
        wallet_verifier = lambda binding: (
            binding["wallet_id"] == "wallet-" + binding["one_id"]
            and binding["authorization_proof"] == "trusted-binding-proof"
        )
        bridge = GovernanceRewardBridge(
            tmp_path / "reward-outbox.sqlite", wallet_provider, wallet_verifier,
            interval_seconds=0.02, decision_ledger=decisions,
            certificate_store=certificates,
        )
        treasury = TreasuryLedger(reward_eligibility_validator=bridge.verify_payload)
        treasury.fund_genesis("500", event_id="genesis:test")
        treasury._commit(
            "test:reserve-seed", "test.reward.reserve.seeded.v1", "test",
            "test:reserve-seed", {"amount_atomic": "500"},
            [
                Posting("REWARD_RESERVE_AVAILABLE", "DEBIT", "500"),
                Posting("TREASURY_AVAILABLE", "CREDIT", "500"),
            ],
        )
        node = P2PNode(
            validator_key, {}, registry, tmp_path / "p2p.sqlite",
            consensus_engine=engine, governance_store=governance,
            allow_legacy_rules=True, treasury_ledger=treasury,
            decision_ledger=decisions, certificate_store=certificates,
            governance_reward_bridge=bridge,
        )
        await node.start("127.0.0.1", 0)
        try:
            async def paid():
                return treasury.balance(wallet_account_id("wallet-" + identity["one_id"])) == 100
            for _ in range(200):
                if await paid():
                    break
                await asyncio.sleep(0.01)
            assert await paid()
            finalized = decisions.get(proposal["proposal_id"])
            assert finalized is not None
            assert certificates.verify(certificates.export_range(finalized["height"], 1)[0])
            assert treasury.balance("REWARD_RESERVE_AVAILABLE") == 400
            assert treasury.balance("TREASURY_AVAILABLE") == 500
        finally:
            await node.close()

    asyncio.run(scenario())
